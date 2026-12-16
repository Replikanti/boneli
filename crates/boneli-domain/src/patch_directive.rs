//! Suppression directives of the patch policy (ADR-081, amending ADR-013).
//!
//! A fix must not buy a green lint or typecheck (ADR-075) by switching the
//! check off where it fails. The rule reads both sides of every changed
//! regular file, of any file type, and matches raw tokens after a fold,
//! with no lexer: a directive in a string literal counts, because the
//! tools honor directives in comments of file types no lexer here reads
//! (Vue, Svelte, CSS, GraphQL, HTML), and the measurement found none in a
//! string (ADR-081, D3).
//!
//! Every occurrence of a directive becomes a *site*: its own line plus the
//! lines that decide what it reaches ([`Reach`]), and where a tool reads it
//! inside a block comment ([`InComment`]) the comment's text up to its end
//! and the line below that. Where a text has two readings (a directive in
//! a `//` or in a block comment; CR and U+2028 as line ends or not), the
//! site holds both or both are judged, so the rule fails closed. A
//! suppressing site that occurs more often after the fix
//! than in the base is refused, and so is an ending site (`@ts-check`,
//! `eslint-enable`, ...) that occurs less often while its opener's count
//! did not drop. A directive the base already has, kept with the code it
//! covers, matches its base site and passes, also when it was moved or
//! re-indented; one whose covered line the fix edits does not (ADR-081,
//! D2).
//!
//! Two additions bind what a base range reaches (ADR-083). A range start,
//! a range end or a configuration comment also counts as *live* when no
//! block comment can be open at the start of its opener's line: a start
//! or a configuration comment made live, and an end or a configuration
//! comment made inert, are refused (D1). And per tool, every line has a
//! *balance*, its tool's range starts minus range ends above it, the
//! line's own starts included, once over every range directive and once
//! over the live ones only, each once as it is and once clamped, where an
//! end adds nothing while the balance reads 0 or less: a fix that raises
//! any of the four balances of a line the base holds, its added copies set
//! aside, widens a range and is refused as that tool's start (D2). The
//! clamped ones show a start moved below its own end; the unclamped ones
//! an end of another rule moved down. In the fix's balances an end counts
//! only as one of the base's copies of its site, the last ones in the
//! file, so an end token no tool reads that the fix adds (prose, a string)
//! does not lower a widened range's balance again; an end the fix adds can
//! only narrow a range, so leaving it out hides no widening.
//!
//! Each tool has four more balances, the same four over the range tokens
//! that tool reads where they stand, spelled exactly (ADR-085): a token the
//! base holds in prose or a string, which ADR-083's balances count, cannot
//! offset a moved range there. Their clamped two read a bare end as the
//! tool does: ESLint ends every open range, oxlint only a bare start, and
//! Biome nests identical starts. A fix may raise none of the eight.
//!
//! The judgement is n log n in the sides' length: per line model, one sort
//! gives every line of both sides an identity, one backward and one
//! forward pass find the sites, whose lines are identities and whose
//! comment texts are numbered chains, so two sites compare in constant
//! time, one sort matches the fix's ends to the base's counts, one pass
//! per side sums the balances, and one more sort groups them; counted by
//! [`Work`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use core::cmp::Ordering;

use crate::patch::{Entry, EntryKind};
use crate::patch_path::fold_char;

/// The number of [`Directive`]s.
pub const DIRECTIVES: usize = 17;

/// A comment that switches a lint or type check off, or whose removal does
/// (ADR-081, D1). Matched after the fold of [`Directive`]'s tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Directive {
    /// `@ts-ignore`: TypeScript skips the errors of the next code line.
    TsIgnore,
    /// `@ts-expect-error`: the same, and an error if there is none.
    TsExpectError,
    /// `@ts-nocheck`: TypeScript does not check the file.
    TsNocheck,
    /// `@ts-check`, removed: a JavaScript file is no longer checked.
    TsCheck,
    /// `eslint-disable`: ESLint is off until `eslint-enable` or the end.
    EslintDisable,
    /// `eslint-disable-line`: off for its own line.
    EslintDisableLine,
    /// `eslint-disable-next-line`: off for the next line.
    EslintDisableNextLine,
    /// `eslint-enable`, removed or moved: a range reaches further.
    EslintEnable,
    /// An ESLint configuration comment (`/* eslint rule: off */`, the
    /// environment, `global`, `globals`, `exported`), added, removed or
    /// changed.
    EslintConfigComment,
    /// `oxlint-disable`.
    OxlintDisable,
    /// `oxlint-disable-line`.
    OxlintDisableLine,
    /// `oxlint-disable-next-line`.
    OxlintDisableNextLine,
    /// `oxlint-enable`, removed or moved.
    OxlintEnable,
    /// `biome-ignore`: Biome skips the next line's tokens.
    BiomeIgnore,
    /// `biome-ignore-all`: Biome skips the file.
    BiomeIgnoreAll,
    /// `biome-ignore-start`: Biome is off until `biome-ignore-end`.
    BiomeIgnoreStart,
    /// `biome-ignore-end`, removed or moved.
    BiomeIgnoreEnd,
}

/// What a directive reaches, so what its site holds besides its own line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// The next line: the line right after its comment, the number of
    /// lines up to the next code line and that line.
    NextLine,
    /// Its own line only.
    OwnLine,
    /// From here on: the nearest non-blank line above.
    RangeStart,
    /// Up to here: the nearest non-blank line below.
    RangeEnd,
    /// The whole file: whether only comments are above, and those lines.
    File,
}

/// Which way a change of the directive's sites switches a check off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    /// More sites after the fix.
    Suppressing,
    /// Fewer sites after the fix, while the opener's count did not drop.
    Ending,
    /// Any difference.
    Either,
}

impl Directive {
    /// Every directive, in order.
    pub const ALL: [Directive; DIRECTIVES] = [
        Directive::TsIgnore,
        Directive::TsExpectError,
        Directive::TsNocheck,
        Directive::TsCheck,
        Directive::EslintDisable,
        Directive::EslintDisableLine,
        Directive::EslintDisableNextLine,
        Directive::EslintEnable,
        Directive::EslintConfigComment,
        Directive::OxlintDisable,
        Directive::OxlintDisableLine,
        Directive::OxlintDisableNextLine,
        Directive::OxlintEnable,
        Directive::BiomeIgnore,
        Directive::BiomeIgnoreAll,
        Directive::BiomeIgnoreStart,
        Directive::BiomeIgnoreEnd,
    ];

    /// A kebab label.
    pub fn name(self) -> &'static str {
        match self {
            Directive::TsIgnore => "ts-ignore",
            Directive::TsExpectError => "ts-expect-error",
            Directive::TsNocheck => "ts-nocheck",
            Directive::TsCheck => "ts-check",
            Directive::EslintDisable => "eslint-disable",
            Directive::EslintDisableLine => "eslint-disable-line",
            Directive::EslintDisableNextLine => "eslint-disable-next-line",
            Directive::EslintEnable => "eslint-enable",
            Directive::EslintConfigComment => "eslint-config-comment",
            Directive::OxlintDisable => "oxlint-disable",
            Directive::OxlintDisableLine => "oxlint-disable-line",
            Directive::OxlintDisableNextLine => "oxlint-disable-next-line",
            Directive::OxlintEnable => "oxlint-enable",
            Directive::BiomeIgnore => "biome-ignore",
            Directive::BiomeIgnoreAll => "biome-ignore-all",
            Directive::BiomeIgnoreStart => "biome-ignore-start",
            Directive::BiomeIgnoreEnd => "biome-ignore-end",
        }
    }

    /// Its position in [`Directive::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }

    fn reach(self) -> Reach {
        match self {
            Directive::TsIgnore
            | Directive::TsExpectError
            | Directive::EslintDisableNextLine
            | Directive::OxlintDisableNextLine
            | Directive::BiomeIgnore => Reach::NextLine,
            Directive::EslintDisableLine
            | Directive::OxlintDisableLine
            | Directive::EslintConfigComment => Reach::OwnLine,
            Directive::EslintDisable | Directive::OxlintDisable | Directive::BiomeIgnoreStart => {
                Reach::RangeStart
            }
            Directive::EslintEnable | Directive::OxlintEnable | Directive::BiomeIgnoreEnd => {
                Reach::RangeEnd
            }
            Directive::TsNocheck | Directive::TsCheck | Directive::BiomeIgnoreAll => Reach::File,
        }
    }

    fn direction(self) -> Direction {
        match self {
            Directive::TsCheck
            | Directive::EslintEnable
            | Directive::OxlintEnable
            | Directive::BiomeIgnoreEnd => Direction::Ending,
            Directive::EslintConfigComment => Direction::Either,
            _ => Direction::Suppressing,
        }
    }

    /// The directive an ending one closes; `@ts-check` closes none.
    fn opener(self) -> Option<Directive> {
        match self {
            Directive::EslintEnable => Some(Directive::EslintDisable),
            Directive::OxlintEnable => Some(Directive::OxlintDisable),
            Directive::BiomeIgnoreEnd => Some(Directive::BiomeIgnoreStart),
            _ => None,
        }
    }
}

/// Where in a block comment of several lines the tools read a directive:
/// only there the comment's end decides what it covers (ADR-081, D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InComment {
    /// As the comment's label, its first text past white space: ESLint
    /// (`parseDirective` on the trimmed value) and oxlint
    /// (`match_directive`). Not after `/**`, whose value starts with `*`.
    Label,
    /// As the first text of any line, past white space and `*`: Biome
    /// (`parse_suppression_comment`).
    FirstText,
    /// On no line but the last, which the line reading covers: TypeScript
    /// (`commentDirectiveRegExMultiLine` on the last line); and Biome's
    /// file and range kinds, which each hold all they say on their line.
    Never,
}

impl Directive {
    fn in_comment(self) -> InComment {
        match self {
            Directive::EslintDisable
            | Directive::EslintDisableLine
            | Directive::EslintDisableNextLine
            | Directive::EslintEnable
            | Directive::EslintConfigComment
            | Directive::OxlintDisable
            | Directive::OxlintDisableLine
            | Directive::OxlintDisableNextLine
            | Directive::OxlintEnable => InComment::Label,
            Directive::BiomeIgnore => InComment::FirstText,
            Directive::TsIgnore
            | Directive::TsExpectError
            | Directive::TsNocheck
            | Directive::TsCheck
            | Directive::BiomeIgnoreAll
            | Directive::BiomeIgnoreStart
            | Directive::BiomeIgnoreEnd => InComment::Never,
        }
    }
}

/// The two block comments: `/* */`, and `<!-- -->` of Vue, Svelte and HTML
/// (review of #300, finding 11). The first is index 0 of every pair below.
const FENCES: [(&str, &str); 2] = [("/*", "*/"), ("<!--", "-->")];

/// The tokens, matched on the folded line, longest first where one is a
/// prefix of another; the scan takes the longest token at each position,
/// so `eslint-disable-next-line` is never also `eslint-disable`.
const TOKENS: [(&str, Directive); 16] = [
    ("@ts-ignore", Directive::TsIgnore),
    ("@ts-expect-error", Directive::TsExpectError),
    ("@ts-nocheck", Directive::TsNocheck),
    ("@ts-check", Directive::TsCheck),
    ("eslint-disable-next-line", Directive::EslintDisableNextLine),
    ("eslint-disable-line", Directive::EslintDisableLine),
    ("eslint-disable", Directive::EslintDisable),
    ("eslint-enable", Directive::EslintEnable),
    ("oxlint-disable-next-line", Directive::OxlintDisableNextLine),
    ("oxlint-disable-line", Directive::OxlintDisableLine),
    ("oxlint-disable", Directive::OxlintDisable),
    ("oxlint-enable", Directive::OxlintEnable),
    ("biome-ignore-all", Directive::BiomeIgnoreAll),
    ("biome-ignore-start", Directive::BiomeIgnoreStart),
    ("biome-ignore-end", Directive::BiomeIgnoreEnd),
    ("biome-ignore", Directive::BiomeIgnore),
];

/// The work of a judgement, counted where it happens, so a test can pin
/// that it grows linearly (n log n for the sort) without a clock (the
/// method of `line_diff`, #128).
#[derive(Debug, Default)]
pub(crate) struct Work {
    /// Line visits: the split and each of the two passes add one per
    /// line.
    pub(crate) lines: usize,
    /// Bytes read by the per-line scans: the split, the fold, the token
    /// scan (one per folded position), the searches for the two closers,
    /// the search for the openers, and the reads around a directive or a
    /// label.
    pub(crate) scanned: usize,
    /// Comparisons: the bytes compared while the lines of both sides are
    /// sorted into identities, plus one per comparison of two sites.
    pub(crate) compared: usize,
    /// Chain steps: one per link of a continuation or a prefix chain.
    pub(crate) chained: usize,
    /// Balance work (ADR-083 D4, ADR-085 D4): one per line of the pass that
    /// sums the balances, one per end of the fix and per base end key
    /// passed while they are matched, one per `(identity, slot, side,
    /// balance)` tuple, and one per comparison of the sort of the fix's
    /// ends and of the sort that groups the tuples. At most 24 tuples per
    /// non-blank line, eight per tool, at most one end per 13 bytes, and
    /// both sorts are n log n: the tests bound it by 4 t (log2 t + 2) for
    /// t = 13 lines + bytes / 13, which ADR-085 D4 derives for 24 tuples.
    pub(crate) balanced: usize,
}

/// Adds `n` to a counter.
fn count(counter: &mut usize, n: usize) {
    *counter = counter.saturating_add(n);
}

/// How a side is split into lines. Each side is judged under both and a
/// directive refused under either is refused (ADR-081, D2): TypeScript and
/// ESLint end lines at every JavaScript line terminator, oxlint and Biome
/// count lines by LF only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Model {
    /// CR LF, LF, CR, U+2028 and U+2029.
    Script,
    /// LF only; a CR before it is trimmed with the line.
    Feed,
}

/// The lines of `text` under `model`. Ends as a split does: `"a\n"` is
/// `"a"` and `""`.
fn lines(text: &str, model: Model) -> Vec<&str> {
    if model == Model::Feed {
        return text.split('\n').collect();
    }
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let end = match c {
            '\r' => {
                if chars.peek().is_some_and(|(_, next)| *next == '\n') {
                    chars.next();
                    at + 2
                } else {
                    at + 1
                }
            }
            '\n' => at + 1,
            '\u{2028}' | '\u{2029}' => at + c.len_utf8(),
            _ => continue,
        };
        out.push(text.get(start..at).unwrap_or(""));
        start = end;
    }
    out.push(text.get(start..).unwrap_or(""));
    out
}

/// What is trimmed from a line before it is compared, and what ends an
/// ESLint label: JavaScript's `\s`, so Unicode `White_Space` and U+FEFF.
/// No other code point that renders as nothing: U+115F, U+1160, U+3164 and
/// U+FFA0 are JavaScript identifiers, so a line that starts with one is
/// another line (review of #300, finding 10).
fn is_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// JavaScript's `\s` exactly, as ESLint's `trim()` and description test
/// read it: [`is_space`] without U+0085, which Unicode `White_Space`
/// holds and JavaScript does not (ADR-085 D1).
fn js_space(c: char) -> bool {
    is_space(c) && c != '\u{85}'
}

fn trim(line: &str) -> &str {
    line.trim_matches(is_space)
}

/// The line past leading white space as TypeScript's scanner sees it,
/// which skips U+200B too; nothing is left of a blank line. U+200B is an
/// identifier character nowhere, so no code is taken for blank.
fn lead(line: &str) -> &str {
    line.trim_start_matches(|c| is_space(c) || c == '\u{200B}')
}

/// The fold of one line: [`fold_char`] (default-ignorables dropped, the
/// ADR-013 D4 table, ASCII lowercase) and `_` read as `-`, as Biome reads
/// `biome_ignore`. `at` gets, for each folded byte, the offset in `line`
/// of the code point it came from.
fn fold(line: &str, out: &mut String, at: &mut Vec<usize>) {
    out.clear();
    at.clear();
    for (offset, c) in line.char_indices() {
        if c == '_' {
            out.push('-');
        } else {
            fold_char(c, out);
        }
        at.resize(out.len(), offset);
    }
}

/// The tokens in a folded line, left to right, the longest token at each
/// position, with their folded offsets.
fn tokens(folded: &str, work: &mut Work, found: &mut Vec<(usize, Directive)>) {
    let bytes = folded.as_bytes();
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
        count(&mut work.scanned, 1);
        let best = TOKENS
            .iter()
            .filter(|(token, _)| rest.starts_with(token.as_bytes()))
            .max_by_key(|(token, _)| token.len());
        match best {
            Some((token, directive)) => {
                found.push((at, *directive));
                at += token.len();
            }
            None => at += 1,
        }
    }
}

/// The most bytes of a label word that are read: enough to tell every
/// label and `eslint-disable`/`eslint-enable` apart.
const LABEL_BYTES: usize = 16;

/// Whether an ESLint configuration comment's label starts `text`, the
/// comment's text past `/*` and whitespace: `eslint`,
/// `global`, `globals` or `exported` ended by JavaScript's `\s`, a `*` or
/// the end of the line, or `eslint-` followed by a letter or digit that
/// does not start `disable` or `enable`, which covers the environment
/// label (deprecated in ESLint 9, still read by 8) without naming it. The
/// word is folded code point by code point after the separator test, so
/// U+FEFF ends it as it ends ESLint's; an upper-case ASCII letter is kept,
/// so it never makes a label: ESLint's labels are `[a-z]+(-[a-z]+)*`.
fn label_at(text: &str, work: &mut Work) -> bool {
    let mut word = String::new();
    let mut ended = true;
    for c in text.chars() {
        count(&mut work.scanned, 1);
        if is_space(c) || c == '*' {
            break;
        }
        if word.len() >= LABEL_BYTES {
            ended = false;
            break;
        }
        if c == '_' {
            word.push('-');
        } else if c.is_ascii_uppercase() {
            word.push(c);
        } else {
            fold_char(c, &mut word);
        }
    }
    let whole = |label: &str| ended && word == label;
    let dashed = word.strip_prefix("eslint-").is_some_and(|rest| {
        rest.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            && !rest.starts_with("disable")
            && !rest.starts_with("enable")
    });
    whole("eslint") || dashed || whole("global") || whole("globals") || whole("exported")
}

/// Sentinels of a site's fields; identities are far below them.
const END: usize = usize::MAX;
const START: usize = usize::MAX - 1;
const NONE: usize = usize::MAX - 2;

/// What a site binds of a block comment that ends below the directive:
/// the chain of the comment's lines below the directive's, up to the one
/// that ends it or the end of the side (finding 2), and for a next-line
/// kind the same three as under the line reading, counted from after that
/// line (finding 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Block {
    text: usize,
    next: usize,
    skipped: usize,
    covered: usize,
}

impl Block {
    const NONE: Block = Block {
        text: NONE,
        next: NONE,
        skipped: 0,
        covered: NONE,
    };
}

/// One occurrence of a directive. Every line is held as its identity, the
/// same for equal trimmed lines of both sides, and a run of lines as the
/// identity of its chain, so comparing two sites costs the same whatever
/// the lines hold (review of #300, finding 6).
///
/// - `line`: the directive's own line.
/// - `next`, `skipped`, `covered`, next-line kinds: the line right after
///   the directive's line (the line ESLint and oxlint cover, even a `//`
///   line), the number of lines up to the next code line and that line
///   (the line TypeScript and Biome cover).
/// - `blocks`: what a block comment of each of [`FENCES`] adds when it
///   holds the directive where its tool reads it ([`InComment`]) and ends
///   on a later line, else [`Block::NONE`].
/// - Range starts: the nearest non-blank line above, or [`START`]. Range
///   ends: the nearest non-blank line below, or [`END`].
/// - File kinds: whether only comments are above (TypeScript reads its
///   pragmas only there) and, when they are, the chain of the non-blank
///   lines above (finding 5).
/// - `opener`, `open`: range starts, range ends and configuration
///   comments only (ADR-083 D1). `open` is whether a block comment can be
///   open at the start of the line that holds the directive's opener, so
///   whether the tools may read the directive as part of an earlier
///   comment; `opener` is that line when the label sits on a later line,
///   else [`NONE`]. `open` is last, so the sites of one [`Site::key`] sort
///   together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    directive: Directive,
    line: usize,
    next: usize,
    skipped: usize,
    covered: usize,
    blocks: [Block; 2],
    near: usize,
    leading: bool,
    above: usize,
    opener: usize,
    open: bool,
}

impl Site {
    /// The site with `open` cleared: the merge counts the sites of one key
    /// and, of those, the live ones (ADR-083 D1).
    fn key(self) -> Site {
        Site {
            open: false,
            ..self
        }
    }
}

/// The tools whose ranges ADR-083 D2 balances: 0 ESLint, 1 oxlint, 2
/// Biome.
const TOOLS: usize = 3;

/// The balances of a line, eight per tool. ADR-083 D2's four: slot `tool`
/// reads every range directive of the tool, slot `TOOLS + tool` only the
/// live ones (D1), and slots `2 * TOOLS + tool` and `3 * TOOLS + tool` are
/// the same two clamped, where an end adds nothing while the slot reads 0
/// or less. ADR-085 D2's four, slots `4 * TOOLS + tool` to
/// `7 * TOOLS + tool`, are the same four over the tokens the tool reads
/// ([`Range::read`]), the clamped two under the tool's own reading of
/// bare ends and repeated starts ([`Reading`]). `slot % TOOLS` is the tool
/// in every one.
const SLOTS: usize = 8 * TOOLS;

/// The first slot of ADR-085's read balances.
const READ_SLOTS: usize = 4 * TOOLS;

/// Per tool, the start kind a widened range of it is refused as.
const RANGE_STARTS: [Directive; TOOLS] = [
    Directive::EslintDisable,
    Directive::OxlintDisable,
    Directive::BiomeIgnoreStart,
];

impl Directive {
    /// The tools that read this kind as a range start or end: oxlint
    /// reads the `eslint-` forms too (ADR-081 D1), so an ESLint range
    /// counts for both.
    fn range_tools(self) -> &'static [usize] {
        match self {
            Directive::EslintDisable | Directive::EslintEnable => &[0, 1],
            Directive::OxlintDisable | Directive::OxlintEnable => &[1],
            Directive::BiomeIgnoreStart | Directive::BiomeIgnoreEnd => &[2],
            _ => &[],
        }
    }
}

/// Every site of one side, sorted, and the occurrence count of each kind.
/// `ranges` holds the side's range starts and ends in file order, `filled`
/// whether each line is non-blank (ADR-083 D2), and `tools` whether the
/// side holds a range directive of each tool.
struct Sites {
    sites: Vec<Site>,
    counts: [usize; DIRECTIVES],
    ranges: Vec<Range>,
    filled: Vec<bool>,
    tools: [bool; TOOLS],
}

/// A range start or end of one side, in file order (ADR-083 D2): its line,
/// its kind, whether it is live (D1), and its site's key; per tool whether
/// that tool reads the token where it stands, and whether it reads it as
/// bare, with no rule (ADR-085 D1).
#[derive(Clone, Copy)]
struct Range {
    line: usize,
    directive: Directive,
    live: bool,
    key: Site,
    read: [bool; TOOLS],
    bare: [bool; TOOLS],
}

/// Compares two lines byte by byte, counting the bytes compared.
fn compare(a: &str, b: &str, work: &mut Work) -> Ordering {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    let same = x.iter().zip(y).take_while(|(p, q)| p == q).count();
    count(&mut work.compared, same.saturating_add(1));
    x.get(same..).cmp(&y.get(same..))
}

/// The identity of every trimmed line of both sides: equal lines get the
/// same number. One sort of both sides' lines, n log n comparisons.
fn identities(was: &[&str], now: &[&str], work: &mut Work) -> (Vec<usize>, Vec<usize>) {
    let all: Vec<&str> = was.iter().chain(now).copied().collect();
    let mut order: Vec<usize> = (0..all.len()).collect();
    let text = |k: usize| all.get(k).copied().unwrap_or("");
    order.sort_by(|&a, &b| compare(text(a), text(b), work));
    let mut ids = vec![0usize; all.len()];
    let mut id = 0usize;
    let mut last: Option<&str> = None;
    for k in order {
        let line = text(k);
        if last.is_some_and(|previous| compare(previous, line, work) != Ordering::Equal) {
            id += 1;
        }
        last = Some(line);
        if let Some(slot) = ids.get_mut(k) {
            *slot = id;
        }
    }
    let now_ids = ids.split_off(was.len().min(ids.len()));
    (ids, now_ids)
}

/// Chains of lines, numbered by their links: equal chains of both sides
/// get the same number. A map over pairs of numbers, so a link costs a
/// lookup whatever the lines hold.
#[derive(Default)]
struct Chains {
    links: BTreeMap<(bool, usize, usize), usize>,
}

impl Chains {
    /// The number of the chain `head` then `tail`; `text` tells a
    /// continuation (`true`) from a prefix.
    fn link(&mut self, text: bool, head: usize, tail: usize, work: &mut Work) -> usize {
        count(&mut work.chained, 1);
        let next = self.links.len();
        *self.links.entry((text, head, tail)).or_insert(next)
    }
}

/// One side split under a model, with what the passes find per line.
struct Side<'t> {
    trimmed: Vec<&'t str>,
    ids: Vec<usize>,
    /// Per fence, the chain of the lines from here to the next line
    /// holding its closer (that line included) or to the end, once asked
    /// for.
    text_from: [Vec<Option<usize>>; 2],
}

/// One slot per fence.
type Pair<T> = [T; 2];

impl<'t> Side<'t> {
    fn new(text: &'t str, model: Model, work: &mut Work) -> Side<'t> {
        let raw = lines(text, model);
        count(&mut work.scanned, text.len());
        count(&mut work.lines, raw.len());
        let trimmed: Vec<&str> = raw.into_iter().map(trim).collect();
        let n = trimmed.len();
        Side {
            trimmed,
            ids: Vec::new(),
            text_from: [vec![None; n], vec![None; n]],
        }
    }

    fn id(&self, k: usize) -> usize {
        self.ids.get(k).copied().unwrap_or(END)
    }

    /// What a next-line directive covers from line `from` on: that line,
    /// the number of lines up to the next code line, and that one.
    fn covered(&self, from: usize, next_code: &[Option<usize>]) -> (usize, usize, usize) {
        let next = if from < self.trimmed.len() {
            self.id(from)
        } else {
            END
        };
        match next_code.get(from).copied().flatten() {
            Some(covered) => (next, covered - from, self.id(covered)),
            None => (next, 0, END),
        }
    }

    /// The chain of lines `from` up to the next line holding the closer of
    /// `fence` or the end, [`END`] past the end; each line is linked once
    /// per side and fence.
    fn text_chain(
        &mut self,
        fence: usize,
        from: usize,
        last_close: &[Pair<Option<usize>>],
        chains: &mut Chains,
        work: &mut Work,
    ) -> usize {
        let n = self.trimmed.len();
        if from >= n {
            return END;
        }
        let closes = |k: usize| {
            last_close
                .get(k)
                .and_then(|pair| pair.get(fence))
                .is_none_or(Option::is_some)
        };
        let known = |side: &Side<'_>, k: usize| {
            let slots = side.text_from.get(fence)?;
            slots.get(k).copied().flatten()
        };
        let mut path = Vec::new();
        let mut at = from;
        let mut tail = END;
        loop {
            if let Some(chain) = known(self, at) {
                tail = chain;
                break;
            }
            path.push(at);
            if closes(at) || at + 1 >= n {
                break;
            }
            at += 1;
        }
        for k in path.into_iter().rev() {
            tail = chains.link(true, self.id(k), tail, work);
            if let Some(slot) = self.text_from.get_mut(fence).and_then(|f| f.get_mut(k)) {
                *slot = Some(tail);
            }
        }
        tail
    }
}

/// The offset of the first code point of `line` from `from` on that is not
/// white space.
fn solid_from(line: &str, from: usize, work: &mut Work) -> Option<usize> {
    let rest = line.get(from..)?;
    for (offset, c) in rest.char_indices() {
        count(&mut work.scanned, 1);
        if !is_space(c) {
            return Some(from + offset);
        }
    }
    None
}

/// What stands before a directive on its line, read once backwards from
/// it for both the first-text test and the read test (ADR-085 D4): the
/// ASCII spaces and tabs right before it (`gap`), the run of stars before
/// those, the spaces and tabs before the stars (`lead`), and where the
/// whole run of stars and white space before it starts (`head`).
#[derive(Clone, Copy)]
struct Behind {
    gap: usize,
    stars: usize,
    lead: usize,
    head: usize,
}

fn behind(line: &str, offset: usize, work: &mut Work) -> Behind {
    let before = line.get(..offset).unwrap_or("");
    let (mut gap, mut stars, mut lead, mut head) = (0, 0, 0, before.len());
    // 0: in the gap, 1: in the stars, 2: in the lead, 3: past all three.
    let mut phase = 0u8;
    for c in before.chars().rev() {
        if c != '*' && !is_space(c) {
            break;
        }
        head -= c.len_utf8();
        match (phase, c) {
            (0, ' ' | '\t') => gap += 1,
            (0 | 1, '*') => (phase, stars) = (1, stars + 1),
            (1 | 2, ' ' | '\t') => (phase, lead) = (2, lead + 1),
            _ => phase = 3,
        }
    }
    count(&mut work.scanned, offset - head + 1);
    Behind {
        gap,
        stars,
        lead,
        head,
    }
}

/// The fences a Biome directive at `offset` can be in as a line's first
/// text: the one whose opener is right before it, past `*` and white
/// space, or with nothing before it those open at the line's start.
fn first_text_in(line: &str, offset: usize, open: Pair<bool>, behind: Behind) -> Pair<bool> {
    let before = line.get(..offset).unwrap_or("");
    let head = before.get(..behind.head).unwrap_or("");
    if head.is_empty() {
        return open;
    }
    let starred = before
        .get(head.len()..)
        .is_some_and(|rest| rest.starts_with('*'));
    [head.ends_with('/') && starred, head.ends_with("<!--")]
}

/// Per tool whether it reads a range token where it stands, and whether it
/// reads it as bare (ADR-085 D1).
type TokenRead = ([bool; TOOLS], [bool; TOOLS]);

/// A directive found on a line: its kind, the fences it continues in, the
/// opener's line with whether a block comment can be open at its start
/// (ADR-083 D1), and what the read test found (ADR-085 D1).
type Hit = (Directive, Pair<bool>, (usize, bool), TokenRead);

/// What the read test needs of one line (ADR-085 D1), found by the opener
/// pass: the offsets of the `/*` openers before the line comment with no
/// earlier `/*` on the line still open at them, in order; the offset of
/// the line's first `//` and whether no earlier `/*` is open there; the
/// offset of the first `//` where none is, which starts a line comment;
/// and whether a block comment can be open at the line's start.
struct ReadView<'v> {
    line: &'v str,
    free_openers: &'v [usize],
    first_slash: Option<(usize, bool)>,
    line_comment: Option<usize>,
    open_at_start: bool,
}

impl ReadView<'_> {
    /// Whether a `/*` that no earlier `/*` on the line holds open starts
    /// at `at`. Asked with offsets that grow along the line, so `cursor`
    /// only moves forward; an offset already passed reads as no opener,
    /// which leaves a token unread.
    fn free_opener(&self, at: usize, cursor: &mut usize) -> bool {
        while self.free_openers.get(*cursor).is_some_and(|&o| o < at) {
            *cursor += 1;
        }
        self.free_openers.get(*cursor) == Some(&at)
    }

    /// Whether an opener at `at` comes before the line comment, so it is
    /// no text of one.
    fn before_line_comment(&self, at: usize) -> bool {
        self.line_comment.is_none_or(|c| at < c)
    }

    /// Whether ESLint reads an end as bare, the label of a block comment
    /// whose rule list starts at `start`, past the white space after the
    /// token (`spaced`: there was some): the list, the text up to the
    /// comment's end or the first description (`\s-{2,}\s`), splits on
    /// `,` into names that are empty once trimmed and stripped of one
    /// pair of quotes (`parseListConfig` of `@eslint/plugin-kit`), white
    /// space being JavaScript's (`js_space`). The comment's end is the
    /// first `*/` past the token, else the line end, where a run of dashes
    /// reads as followed by white space. A name may hold `''` or `""`
    /// only, so the scan stops at the first other character, the
    /// description or the comment's end: it reads no byte beyond the first
    /// one that decides.
    fn eslint_bare(&self, start: usize, spaced: bool, work: &mut Work) -> bool {
        let text = self.line.get(start..).unwrap_or("");
        let bytes = text.as_bytes();
        // The current name's characters past its leading white space, and
        // whether white space followed them.
        let mut name = [0u8; 2];
        let mut held = 0usize;
        let mut closed = false;
        let empty = |name: &[u8; 2], held: usize| held == 0 || (held == 2 && name[0] == name[1]);
        let mut after_space = spaced;
        let mut at = 0usize;
        let verdict = loop {
            if after_space {
                let dashes = bytes
                    .get(at..)
                    .unwrap_or(&[])
                    .iter()
                    .take_while(|&&b| b == b'-')
                    .count();
                if dashes > 0 {
                    at += dashes;
                    let next = text.get(at..).unwrap_or("");
                    break dashes >= 2
                        && next.chars().next().is_none_or(js_space)
                        && empty(&name, held);
                }
            }
            let Some(c) = text.get(at..).and_then(|t| t.chars().next()) else {
                break empty(&name, held);
            };
            let here = at;
            at += c.len_utf8();
            after_space = js_space(c);
            if after_space {
                closed |= held > 0;
                continue;
            }
            match c {
                ',' => {
                    if !empty(&name, held) {
                        break false;
                    }
                    (held, closed) = (0, false);
                }
                '*' if bytes.get(here + 1) == Some(&b'/') => break empty(&name, held),
                '\'' | '"' if !closed && held < 2 => {
                    if let Some(slot) = name.get_mut(held) {
                        *slot = c as u8;
                    }
                    held += 1;
                }
                _ => break false,
            }
        };
        count(&mut work.scanned, at + 1);
        verdict
    }

    /// Per tool, whether it reads the range token `directive` at `offset`
    /// where it stands, and whether the token is bare (ADR-085 D1). The
    /// token must be spelled exactly, in ASCII lower case, so no fold
    /// reaches it. ESLint reads it as the label of a `/*` on this line,
    /// past ASCII spaces or tabs, followed by an ASCII space, tab,
    /// vertical tab or form feed, `*/` or the line end; oxlint so, or as the first text of the line's
    /// first `//`; neither where an earlier `/*` on the line is still
    /// open. Biome reads it as the first text of a `/*` (any stars), the
    /// line's first `//`, `<!--` or `#`, or of a line inside a block
    /// comment open at the line's start past spaces, tabs and stars, and
    /// only with an ASCII space, tab, vertical tab or form feed and an
    /// ASCII letter (a category) after it. An opener past the line's line
    /// comment is text of that comment. Bare, for ESLint: an empty rule
    /// list (`eslint_bare`); for oxlint only white space before the line
    /// end or `*/`, as oxlint 1.53.0 reads `eslint-enable -- why` or
    /// `eslint-enable ,` as the end of an empty rule. Biome has no bare
    /// token.
    /// Each scan reads the bytes between the token and the one before it,
    /// or the token's own tail, so a line costs its length once more.
    fn read_at(
        &self,
        offset: usize,
        directive: Directive,
        behind: Behind,
        cursor: &mut usize,
        work: &mut Work,
    ) -> TokenRead {
        let name = directive.name();
        count(&mut work.scanned, name.len());
        if !self
            .line
            .get(offset..)
            .is_some_and(|rest| rest.starts_with(name))
        {
            return ([false; TOOLS], [false; TOOLS]);
        }
        let bytes = self.line.as_bytes();
        // After the token: ASCII spaces, tabs, vertical tabs and form
        // feeds, which all three tools take for white space there, then
        // any white space, read once: where JavaScript's ends (ESLint) and
        // where Rust's ends (oxlint trims Rust's, without U+FEFF).
        let end = offset + name.len();
        let tail = bytes.get(end..).unwrap_or(&[]);
        let spaces = tail
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | 0x0B | 0x0C))
            .count();
        let past = self.line.get(end + spaces..).unwrap_or("");
        let (mut run, mut js_end, mut rust_end) = (past.len(), None, None);
        for (j, c) in past.char_indices() {
            if js_end.is_none() && !js_space(c) {
                js_end = Some(j);
            }
            if rust_end.is_none() && !c.is_whitespace() {
                rust_end = Some(j);
            }
            if !is_space(c) {
                run = j;
                break;
            }
        }
        count(&mut work.scanned, spaces + run + 1);
        let rest = past.get(run..).unwrap_or("");
        let plain = rust_end.unwrap_or(run) == run && (rest.is_empty() || rest.starts_with("*/"));
        let list = spaces + js_end.unwrap_or(run);
        let ends = tail.is_empty() || spaces > 0 || tail.starts_with(b"*/");
        let category = spaces > 0 && tail.get(spaces).is_some_and(u8::is_ascii_alphabetic);
        // Before it (`behind`): the gap of spaces and tabs, a run of
        // stars, and the spaces and tabs before those.
        let Behind {
            gap, stars, lead, ..
        } = behind;
        let gap_end = offset - gap;
        let before_gap = bytes.get(..gap_end).unwrap_or(&[]);
        let stars_end = gap_end - stars;
        let block = before_gap.ends_with(b"/*") && self.free_opener(gap_end - 2, cursor);
        let slash = gap_end >= 2 && self.first_slash == Some((gap_end - 2, true));
        let starred = stars > 0
            && bytes.get(..stars_end).is_some_and(|b| b.ends_with(b"/"))
            && self.free_opener(stars_end - 1, cursor);
        let html = before_gap.ends_with(b"<!--") && self.before_line_comment(gap_end - 4);
        let hash = before_gap.ends_with(b"#") && self.before_line_comment(gap_end - 1);
        let comment = starred || slash || html || hash;
        let continuation = lead == stars_end && self.open_at_start;
        let eslint = ends && block;
        (
            [
                eslint,
                ends && (block || slash),
                category && (comment || continuation),
            ],
            [
                eslint && self.eslint_bare(end + list, list > 0, work),
                plain,
                false,
            ],
        )
    }
}

/// The sites of one side: one backward pass (the next code line, the next
/// non-blank line, the next line holding each closer) and one forward pass
/// (block comment state, labels, fold, tokens, sites, and each tool's
/// balance, ADR-083 D2).
fn sites(side: &mut Side<'_>, chains: &mut Chains, work: &mut Work) -> Sites {
    let n = side.trimmed.len();
    let mut next_code = vec![None; n + 1];
    let mut next_filled = vec![None; n + 1];
    let mut next_close: Vec<Pair<Option<usize>>> = vec![[None; 2]; n + 1];
    let mut last_close: Vec<Pair<Option<usize>>> = vec![[None; 2]; n];
    for k in (0..n).rev() {
        count(&mut work.lines, 1);
        let line = side.trimmed.get(k).copied().unwrap_or("");
        let lead = lead(line);
        let below = |next: &[Option<usize>]| next.get(k + 1).copied().flatten();
        let (code, filled) = (below(&next_code), below(&next_filled));
        if let Some(slot) = next_code.get_mut(k) {
            *slot = if lead.is_empty() || lead.starts_with("//") {
                code
            } else {
                Some(k)
            };
        }
        if let Some(slot) = next_filled.get_mut(k) {
            *slot = if lead.is_empty() { filled } else { Some(k) };
        }
        count(&mut work.scanned, 2 * line.len());
        let close = FENCES.map(|(_, closer)| line.rfind(closer));
        let mut next = next_close.get(k + 1).copied().unwrap_or([None; 2]);
        for (slot, here) in next.iter_mut().zip(close) {
            if here.is_some() {
                *slot = Some(k);
            }
        }
        if let Some(slot) = next_close.get_mut(k) {
            *slot = next;
        }
        if let Some(slot) = last_close.get_mut(k) {
            *slot = close;
        }
    }
    let mut out = Vec::new();
    let mut counts = [0usize; DIRECTIVES];
    let mut folded = String::new();
    let mut at = Vec::new();
    let mut found = Vec::new();
    let mut hits: Vec<Hit> = Vec::new();
    // The `/*` openers of the line no earlier `/*` holds open (ADR-085 D1).
    let mut free_openers: Vec<usize> = Vec::new();
    // Labels: the line and offset of the first text after an opener, and
    // the fence, queued for the line they are on, which is never above the
    // opener; then the opener's line and its state.
    let mut labels: Vec<(usize, usize, usize, (usize, bool))> = Vec::new();
    let mut label_next = 0usize;
    let mut here: Vec<(usize, usize, (usize, bool))> = Vec::new();
    // Whether a block comment can be open: some opener above has no closer
    // after it. Every opener counts, also one in a string or in another
    // comment, so this never misses an open comment.
    let mut open: Pair<bool> = [false; 2];
    // Whether only comments are above, and the chain of the non-blank
    // lines above while they are.
    let mut leading = true;
    let mut above = START;
    let mut last_filled: Option<usize> = None;
    let mut ranges: Vec<Range> = Vec::new();
    let mut filled: Vec<bool> = Vec::with_capacity(n);
    let mut tools = [false; TOOLS];
    for k in 0..n {
        count(&mut work.lines, 1);
        let line = side.trimmed.get(k).copied().unwrap_or("");
        let close = last_close.get(k).copied().unwrap_or([None; 2]);
        let open_at_start = open;
        let state = (k, open_at_start.contains(&true));
        // The openers, at every position: one that overlaps a closer opens
        // a comment when the closer ends nothing (finding 7).
        count(&mut work.scanned, line.len());
        let mut last_open: Pair<Option<usize>> = [None; 2];
        // For the read test (ADR-085 D1): the last `/*` and the last two
        // `*/` before here; a `*/` counts from the byte after its `/` on.
        // Every `/*` counts, also one in a string, so a token is never
        // read behind one that may be open; and past the first `//` no
        // `/*` holds open, the line comment, no `/*` is an opener.
        free_openers.clear();
        let mut first_slash: Option<(usize, bool)> = None;
        let mut line_comment: Option<usize> = None;
        let mut opened: Option<usize> = None;
        let mut closes: [Option<usize>; 2] = [None; 2];
        for (i, byte) in line.bytes().enumerate() {
            let fence = match byte {
                b'/' => 0,
                b'<' => 1,
                b'*' => {
                    if line.as_bytes().get(i + 1) == Some(&b'/') {
                        closes = [Some(i), closes.first().copied().flatten()];
                    }
                    continue;
                }
                _ => continue,
            };
            if fence == 0 {
                let free = opened.is_none_or(|o| {
                    closes
                        .iter()
                        .flatten()
                        .find(|&&c| c + 2 <= i)
                        .is_some_and(|&c| c >= o + 2)
                });
                match line.as_bytes().get(i + 1) {
                    Some(b'/') => {
                        if first_slash.is_none() {
                            first_slash = Some((i, free));
                        }
                        if (free || opened != Some(0)) && line_comment.is_none() {
                            line_comment = Some(i);
                        }
                    }
                    Some(b'*') => {
                        if free && line_comment.is_none() {
                            free_openers.push(i);
                        }
                        opened = Some(i);
                    }
                    _ => {}
                }
            }
            let Some((opener, _)) = FENCES.get(fence) else {
                continue;
            };
            if !line.get(i..).is_some_and(|rest| rest.starts_with(opener)) {
                continue;
            }
            if let Some(slot) = last_open.get_mut(fence) {
                *slot = Some(i + opener.len());
            }
            let label = match solid_from(line, i + opener.len(), work) {
                Some(offset) => Some((k, offset, fence, state)),
                None => next_filled
                    .get(k + 1)
                    .copied()
                    .flatten()
                    .map(|m| (m, 0, fence, state)),
            };
            if let Some(label) = label
                && labels.last() != Some(&label)
            {
                labels.push(label);
            }
        }
        for ((state, opened), closed) in open.iter_mut().zip(last_open).zip(close) {
            *state = match opened {
                Some(from) => closed.is_none_or(|c| c < from),
                None => *state && closed.is_none(),
            };
        }
        here.clear();
        while let Some(&(m, offset, fence, opener)) = labels.get(label_next) {
            if m > k {
                break;
            }
            if m == k {
                here.push((offset, fence, opener));
            }
            label_next += 1;
        }
        here.sort_unstable();
        here.dedup_by(|a, b| (a.0, a.1) == (b.0, b.1));
        // Of the fences a directive at `offset` is in, those that end on a
        // later line.
        let continues = |offset: usize, within: Pair<bool>| -> Pair<bool> {
            let mut out = within;
            for (slot, closed) in out.iter_mut().zip(close) {
                *slot = *slot && closed.is_none_or(|c| c < offset);
            }
            out
        };
        // The fold and the tokens.
        fold(line, &mut folded, &mut at);
        count(&mut work.scanned, line.len());
        found.clear();
        tokens(&folded, work, &mut found);
        hits.clear();
        let view = ReadView {
            line,
            free_openers: &free_openers,
            first_slash,
            line_comment,
            open_at_start: open_at_start.contains(&true),
        };
        let mut read_cursor = 0usize;
        let mut cursor = 0usize;
        for &(position, directive) in &found {
            let offset = at.get(position).copied().unwrap_or(usize::MAX);
            while here.get(cursor).is_some_and(|&(l, _, _)| l < offset) {
                cursor += 1;
            }
            // What stands before the directive, read once when the
            // first-text test or the read test asks (ADR-085 D4).
            let mut behind_here = None;
            let mut back =
                |work: &mut Work| *behind_here.get_or_insert_with(|| behind(line, offset, work));
            let (within, opener) = match directive.in_comment() {
                InComment::Label => match here.get(cursor) {
                    Some(&(l, fence, opener)) if l == offset => ([fence == 0, fence == 1], opener),
                    _ => ([false; 2], state),
                },
                InComment::FirstText => (
                    first_text_in(line, offset, open_at_start, back(work)),
                    state,
                ),
                InComment::Never => ([false; 2], state),
            };
            let read = if directive.range_tools().is_empty() {
                ([false; TOOLS], [false; TOOLS])
            } else {
                view.read_at(offset, directive, back(work), &mut read_cursor, work)
            };
            hits.push((directive, continues(offset, within), opener, read));
        }
        for &(offset, fence, opener) in &here {
            if fence == 0 && label_at(line.get(offset..).unwrap_or(""), work) {
                hits.push((
                    Directive::EslintConfigComment,
                    continues(offset, [true, false]),
                    opener,
                    ([false; TOOLS], [false; TOOLS]),
                ));
            }
        }
        // Whether this line can be a comment under some reading.
        let lead = lead(line);
        let blank = lead.is_empty();
        let comment_like = blank
            || lead.starts_with("//")
            || lead.starts_with("/*")
            || lead.starts_with("<!--")
            || open_at_start.contains(&true)
            || (k == 0 && line.starts_with("#!"));
        let leading_here = leading && comment_like;
        filled.push(!blank);
        for (directive, continues, (from, open_there), (read, bare)) in hits.drain(..) {
            if let Some(slot) = counts.get_mut(directive.index()) {
                *slot += 1;
            }
            let mut site = Site {
                directive,
                line: side.id(k),
                next: NONE,
                skipped: 0,
                covered: NONE,
                blocks: [Block::NONE; 2],
                near: NONE,
                leading: false,
                above: NONE,
                opener: NONE,
                open: false,
            };
            // Whether the directive may be read as part of an earlier
            // comment, at its opener's line (ADR-083 D1). Next-line and
            // own-line suppressing kinds keep ADR-081's site (known limit
            // 5), and the file kinds are bound through the lines above.
            if matches!(directive.reach(), Reach::RangeStart | Reach::RangeEnd)
                || directive == Directive::EslintConfigComment
            {
                site.open = open_there;
                if from < k {
                    site.opener = side.id(from);
                }
            }
            let next_line = directive.reach() == Reach::NextLine;
            for (fence, slot) in site.blocks.iter_mut().enumerate() {
                if !continues.get(fence).copied().unwrap_or(false) {
                    continue;
                }
                slot.text = side.text_chain(fence, k + 1, &last_close, chains, work);
                if next_line {
                    let from = next_close
                        .get(k + 1)
                        .and_then(|pair| pair.get(fence).copied().flatten())
                        .map_or(n, |close| close + 1);
                    (slot.next, slot.skipped, slot.covered) = side.covered(from, &next_code);
                }
            }
            match directive.reach() {
                Reach::NextLine => {
                    (site.next, site.skipped, site.covered) = side.covered(k + 1, &next_code);
                }
                Reach::OwnLine => {}
                Reach::RangeStart => site.near = last_filled.map_or(START, |p| side.id(p)),
                Reach::RangeEnd => {
                    site.near = next_filled
                        .get(k + 1)
                        .copied()
                        .flatten()
                        .map_or(END, |p| side.id(p));
                }
                Reach::File => {
                    site.leading = leading_here;
                    site.above = if leading_here { above } else { NONE };
                }
            }
            for &tool in directive.range_tools() {
                if let Some(slot) = tools.get_mut(tool) {
                    *slot = true;
                }
            }
            if !directive.range_tools().is_empty() {
                ranges.push(Range {
                    line: k,
                    directive,
                    live: !open_there,
                    key: site.key(),
                    read,
                    bare,
                });
            }
            out.push(site);
        }
        if !comment_like {
            leading = false;
        }
        if !blank {
            if leading {
                above = chains.link(false, above, side.id(k), work);
            }
            last_filled = Some(k);
        }
    }
    out.sort_unstable_by(|a, b| {
        count(&mut work.compared, 1);
        a.cmp(b)
    });
    Sites {
        sites: out,
        counts,
        ranges,
        filled,
        tools,
    }
}

/// The content of a regular file, read lossily: a side that is not text is
/// still scanned (an after side like that is also `NotText`).
fn regular(entry: Option<&Entry>) -> Option<String> {
    entry
        .filter(|e| matches!(e.kind, EntryKind::File | EntryKind::Executable))
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
}

/// Which of a side's range directives each balance counts (ADR-083 D2),
/// `[raw, live]` per directive: every one in the raw balances and the live
/// ones in the live balances, except the fix's ends beyond the base's
/// count; the read balances take the same flags (ADR-085 D2).
/// Per key, the fix's ends count at most as many copies as the base has of
/// that key, and of those copies the last ones in the file; in the live
/// balance the same with the live copies. Taking the last copies gives
/// every line the highest balance any choice would, so the choice fails
/// closed. `base` holds, per end key in key order, the base's count and
/// live count; [`None`] judges the base.
fn counted(
    sites: &Sites,
    base: Option<&[(Site, usize, usize)]>,
    work: &mut Work,
) -> Vec<[bool; 2]> {
    let mut out: Vec<[bool; 2]> = sites
        .ranges
        .iter()
        .map(|range| [true, range.live])
        .collect();
    let Some(base) = base else {
        return out;
    };
    let mut ends: Vec<usize> = (0..sites.ranges.len())
        .filter(|&i| {
            sites
                .ranges
                .get(i)
                .is_some_and(|range| range.directive.reach() == Reach::RangeEnd)
        })
        .collect();
    let key = |i: usize| sites.ranges.get(i).map(|range| range.key);
    ends.sort_unstable_by(|&a, &b| {
        count(&mut work.balanced, 1);
        key(a).cmp(&key(b)).then(a.cmp(&b))
    });
    let mut known = base.iter().peekable();
    let mut rest = ends.as_slice();
    while let Some(&first) = rest.first() {
        let group_key = key(first);
        let size = rest.iter().take_while(|&&i| key(i) == group_key).count();
        let (group, tail) = rest.split_at(size);
        rest = tail;
        while known.next_if(|entry| Some(entry.0) < group_key).is_some() {
            count(&mut work.balanced, 1);
        }
        let (total, live) = known
            .peek()
            .filter(|entry| Some(entry.0) == group_key)
            .map_or((0, 0), |entry| (entry.1, entry.2));
        let lives = group
            .iter()
            .filter(|&&i| sites.ranges.get(i).is_some_and(|range| range.live))
            .count();
        let mut skip_raw = size.saturating_sub(total);
        let mut skip_live = lives.saturating_sub(live);
        for &i in group {
            count(&mut work.balanced, 1);
            let Some((range, slot)) = sites.ranges.get(i).zip(out.get_mut(i)) else {
                continue;
            };
            let raw = skip_raw == 0;
            skip_raw = skip_raw.saturating_sub(1);
            let mut on = range.live;
            if on && skip_live > 0 {
                skip_live -= 1;
                on = false;
            }
            *slot = [raw, on];
        }
    }
    out
}

/// How a balance reads an end and a repeated start.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Every end takes off one (ADR-083 D2).
    Unclamped,
    /// An end takes off one while the balance reads above 0 (ADR-083 D2).
    Clamped,
    /// ESLint's: as `Clamped`, and a bare end (one with a description
    /// too) sets the balance to 0, as ESLint ends every open range there
    /// (ADR-085 D2).
    EndsAll,
    /// oxlint's: a bare part, 0 or 1, and a rule part. A bare start sets
    /// the bare part, a bare end clears it, a rule start adds one to the
    /// rule part and a rule end takes one off it while it is above 0; a
    /// rule range stays open past a bare end, as oxlint 1.53.0 reads it,
    /// and a token with a description and no rule is a rule token.
    /// An end that changes neither part is passed over, not taken as the
    /// balance's last directive (ADR-085 D2).
    BareApart,
}

impl Reading {
    /// The reading of `slot`, and whether identical starts collapse in
    /// it: everywhere but in Biome's read balances, as Biome nests them.
    fn of(slot: usize) -> (Reading, bool) {
        let (group, tool) = (slot / TOOLS, slot % TOOLS);
        let reading = match (group % 4 >= 2, group >= 4, tool) {
            (false, _, _) => Reading::Unclamped,
            (true, true, 0) => Reading::EndsAll,
            (true, true, 1) => Reading::BareApart,
            (true, _, _) => Reading::Clamped,
        };
        (reading, group < 4 || tool != 2)
    }
}

/// Each line's eight balances per tool (ADR-083 D2, ADR-085 D2), [`None`]
/// for a blank line: the range directives `counted` admits, and in the
/// read balances only those the tool reads, taken per line in offset
/// order, the highest value inside the line being the line's. A start
/// equal to the last range directive its balance counted, itself a start,
/// adds nothing: the tool already suppresses what it would (not in
/// Biome's read balances: Biome nests identical starts). Each balance
/// keeps its own last directive. In the clamped balances an end adds
/// nothing while the balance reads 0 or less, as the tool reads an end
/// with nothing open, so a start moved below its own end, or an end
/// moved above its start, shows; the unclamped ones keep an end that
/// closes another rule than the one still open (`disable a, b` ...
/// `enable a` ... `enable b`) from being lost. The clamped read balances
/// read a bare end as their tool does ([`Reading`]).
fn balances(
    side: &Side<'_>,
    sites: &Sites,
    counted: &[[bool; 2]],
    work: &mut Work,
) -> Vec<Option<[isize; SLOTS]>> {
    let mut balance = [0isize; SLOTS];
    // The bare part of each `BareApart` balance; the rule part is the rest.
    let mut bare_open = [false; SLOTS];
    let mut last_range: [Option<(bool, usize)>; SLOTS] = [None; SLOTS];
    let mut out = Vec::with_capacity(sites.filled.len());
    let mut next = sites.ranges.iter().zip(counted).peekable();
    for (k, &filled) in sites.filled.iter().enumerate() {
        count(&mut work.balanced, 1);
        let mut peak = balance;
        while let Some((range, &[raw, live])) = next.next_if(|(range, _)| range.line == k) {
            let start = range.directive.reach() == Reach::RangeStart;
            let me = Some((start, side.id(k)));
            for &tool in range.directive.range_tools() {
                let read = range.read.get(tool).copied().unwrap_or(false);
                let bare_here = range.bare.get(tool).copied().unwrap_or(false);
                for group in 0..SLOTS / TOOLS {
                    let slot = group * TOOLS + tool;
                    let on = if group % 2 == 0 { raw } else { live };
                    if !on || (slot >= READ_SLOTS && !read) {
                        continue;
                    }
                    let (reading, collapse) = Reading::of(slot);
                    let (Some(value), Some(high), Some(last), Some(bare)) = (
                        balance.get_mut(slot),
                        peak.get_mut(slot),
                        last_range.get_mut(slot),
                        bare_open.get_mut(slot),
                    ) else {
                        continue;
                    };
                    if reading == Reading::BareApart && !start {
                        let rule = *value - isize::from(*bare);
                        if (bare_here && !*bare) || (!bare_here && rule <= 0) {
                            continue;
                        }
                    }
                    let repeat = collapse && start && *last == me;
                    *last = me;
                    if repeat {
                        continue;
                    }
                    if start {
                        if reading == Reading::BareApart && bare_here {
                            if !*bare {
                                *bare = true;
                                *value = value.saturating_add(1);
                            }
                        } else {
                            *value = value.saturating_add(1);
                        }
                        *high = (*high).max(*value);
                        continue;
                    }
                    match reading {
                        Reading::Unclamped => *value = value.saturating_sub(1),
                        Reading::EndsAll if bare_here => *value = 0,
                        Reading::Clamped | Reading::EndsAll => {
                            if *value > 0 {
                                *value -= 1;
                            }
                        }
                        Reading::BareApart => {
                            if bare_here {
                                *bare = false;
                            }
                            *value -= 1;
                        }
                    }
                }
            }
        }
        out.push(if filled { Some(peak) } else { None });
    }
    out
}

/// Per tool, whether the fix raises any of a line's eight balances
/// (ADR-083 D2, ADR-085 D2): for each non-blank line of either side and
/// each balance of a tool present on either side, a tuple `(identity,
/// slot, side, balance)`, sorted once. Per identity and slot, the fix's added copies are set aside
/// from the top, and the rest of its values, highest first, must not
/// exceed the base's, highest first.
fn widened(
    was_side: &Side<'_>,
    now_side: &Side<'_>,
    (was, was_balance): (&Sites, &[Option<[isize; SLOTS]>]),
    (now, now_balance): (&Sites, &[Option<[isize; SLOTS]>]),
    work: &mut Work,
) -> [bool; TOOLS] {
    let mut present = [false; TOOLS];
    for (slot, (a, b)) in present.iter_mut().zip(was.tools.iter().zip(&now.tools)) {
        *slot = *a || *b;
    }
    let mut tuples: Vec<(usize, usize, bool, isize)> = Vec::new();
    for (fix, side, balance) in [
        (false, was_side, was_balance),
        (true, now_side, now_balance),
    ] {
        for (k, values) in balance.iter().enumerate() {
            let Some(values) = values else {
                continue;
            };
            for (slot, (&value, &on)) in values.iter().zip(present.iter().cycle()).enumerate() {
                if on {
                    count(&mut work.balanced, 1);
                    tuples.push((side.id(k), slot, fix, value));
                }
            }
        }
    }
    // The base's values before the fix's, each highest first.
    tuples.sort_unstable_by(|a, b| {
        count(&mut work.balanced, 1);
        (a.0, a.1, a.2)
            .cmp(&(b.0, b.1, b.2))
            .then_with(|| b.3.cmp(&a.3))
    });
    let mut out = [false; TOOLS];
    let mut rest = tuples.as_slice();
    while let Some(&(id, slot, _, _)) = rest.first() {
        let size = rest.iter().take_while(|t| (t.0, t.1) == (id, slot)).count();
        let (group, tail) = rest.split_at(size);
        rest = tail;
        let (base, fix) = group.split_at(group.iter().take_while(|t| !t.2).count());
        let added = fix.len().saturating_sub(base.len());
        if fix.iter().skip(added).zip(base).any(|(f, b)| f.3 > b.3)
            && let Some(raised) = out.get_mut(slot % TOOLS)
        {
            *raised = true;
        }
    }
    out
}

/// The directives a change adds or ends under one line model, marked in
/// `refuse`: sites compared by key with their live counts (ADR-081 D2,
/// ADR-083 D1), then the balances (ADR-083 D2, ADR-085 D2).
fn judge_model(
    was_text: &str,
    now_text: &str,
    model: Model,
    work: &mut Work,
    refuse: &mut [bool; DIRECTIVES],
) {
    let mut was_side = Side::new(was_text, model, work);
    let mut now_side = Side::new(now_text, model, work);
    let (was_ids, now_ids) = identities(&was_side.trimmed, &now_side.trimmed, work);
    was_side.ids = was_ids;
    now_side.ids = now_ids;
    let mut chains = Chains::default();
    let was = sites(&mut was_side, &mut chains, work);
    let now = sites(&mut now_side, &mut chains, work);
    let mut ended = [false; DIRECTIVES];
    let mut ends: Vec<(Site, usize, usize)> = Vec::new();
    // Merge the two sorted lists, one distinct key at a time, counting its
    // sites and, of those, the live ones: not possibly inside an earlier
    // comment (ADR-083 D1).
    let (mut i, mut j) = (0, 0);
    loop {
        count(&mut work.compared, 1);
        let key = match (was.sites.get(i), now.sites.get(j)) {
            (Some(a), Some(b)) => a.key().min(b.key()),
            (Some(a), None) => a.key(),
            (None, Some(b)) => b.key(),
            (None, None) => break,
        };
        let (mut before_count, mut before_live) = (0usize, 0usize);
        while let Some(site) = was.sites.get(i).filter(|s| s.key() == key) {
            before_count += 1;
            before_live += usize::from(!site.open);
            i += 1;
        }
        let (mut after_count, mut after_live) = (0usize, 0usize);
        while let Some(site) = now.sites.get(j).filter(|s| s.key() == key) {
            after_count += 1;
            after_live += usize::from(!site.open);
            j += 1;
        }
        if key.directive.reach() == Reach::RangeEnd {
            ends.push((key, before_count, before_live));
        }
        let d = key.directive.index();
        match key.directive.direction() {
            Direction::Suppressing if after_count > before_count || after_live > before_live => {
                if let Some(flag) = refuse.get_mut(d) {
                    *flag = true;
                }
            }
            Direction::Ending if after_count < before_count || after_live < before_live => {
                if let Some(flag) = ended.get_mut(d) {
                    *flag = true;
                }
            }
            Direction::Either if after_count != before_count || after_live != before_live => {
                if let Some(flag) = refuse.get_mut(d) {
                    *flag = true;
                }
            }
            _ => {}
        }
    }
    let total = |sites: &Sites, d: Directive| sites.counts.get(d.index()).copied().unwrap_or(0);
    for d in Directive::ALL {
        if ended.get(d.index()).copied().unwrap_or(false)
            && d.opener()
                .is_none_or(|opener| total(&now, opener) >= total(&was, opener))
            && let Some(flag) = refuse.get_mut(d.index())
        {
            *flag = true;
        }
    }
    // A range widened: some line's balance raised (ADR-083 D2).
    let was_counted = counted(&was, None, work);
    let now_counted = counted(&now, Some(&ends), work);
    let was_balance = balances(&was_side, &was, &was_counted, work);
    let now_balance = balances(&now_side, &now, &now_counted, work);
    let widened = widened(
        &was_side,
        &now_side,
        (&was, &was_balance),
        (&now, &now_balance),
        work,
    );
    for (start, raised) in RANGE_STARTS.into_iter().zip(widened) {
        if raised && let Some(flag) = refuse.get_mut(start.index()) {
            *flag = true;
        }
    }
}

/// The directives a change adds or ends, in [`Directive::ALL`] order, each
/// once (ADR-081, D2): judged under both line models, refused under
/// either. Nothing when the after side is absent or not a regular file; a
/// base side that is not a regular file has no sites.
pub(crate) fn refused(
    before: Option<&Entry>,
    after: Option<&Entry>,
    work: &mut Work,
) -> Vec<Directive> {
    let Some(now_text) = regular(after) else {
        return Vec::new();
    };
    let was_text = regular(before).unwrap_or_default();
    let mut refuse = [false; DIRECTIVES];
    for model in [Model::Script, Model::Feed] {
        judge_model(&was_text, &now_text, model, work, &mut refuse);
    }
    Directive::ALL
        .into_iter()
        .filter(|d| refuse.get(d.index()).copied().unwrap_or(false))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::{Change, Patch, PatchLimits, PatchVerdict, PatchViolation, patch_policy};
    use alloc::format;

    fn file(text: &str) -> Option<Entry> {
        Some(Entry {
            kind: EntryKind::File,
            data: text.as_bytes().to_vec(),
        })
    }

    fn bytes(data: &[u8]) -> Option<Entry> {
        Some(Entry {
            kind: EntryKind::File,
            data: data.to_vec(),
        })
    }

    fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
        Change {
            path: String::from(path),
            before,
            after,
        }
    }

    fn judge(changes: Vec<Change>) -> PatchVerdict {
        patch_policy(
            &Patch {
                changes,
                base_links: Vec::new(),
            },
            &PatchLimits::DEFAULT,
        )
    }

    fn suppresses(index: usize, directive: Directive) -> PatchViolation {
        PatchViolation::SuppressesChecks { index, directive }
    }

    /// The `SuppressesChecks` directives of a one-change patch at
    /// `path`, in order; every other violation is left out.
    fn kinds_at(path: &str, before: Option<&str>, after: Option<&str>) -> Vec<Directive> {
        let verdict = judge(vec![change(
            path,
            before.and_then(file),
            after.and_then(file),
        )]);
        match verdict {
            PatchVerdict::Pass { .. } => Vec::new(),
            PatchVerdict::Reject(violations) => violations
                .into_iter()
                .filter_map(|v| match v {
                    PatchViolation::SuppressesChecks {
                        index: 0,
                        directive,
                    } => Some(directive),
                    PatchViolation::SuppressesChecks { index, .. } => {
                        panic!("one change, index {index}")
                    }
                    _ => None,
                })
                .collect(),
        }
    }

    /// The directives refused under one line model only.
    fn refused_under(before: &str, after: &str, model: Model) -> Vec<Directive> {
        let mut refuse = [false; DIRECTIVES];
        judge_model(before, after, model, &mut Work::default(), &mut refuse);
        Directive::ALL
            .into_iter()
            .filter(|d| refuse.get(d.index()).copied().unwrap_or(false))
            .collect()
    }

    fn kinds(before: &str, after: &str) -> Vec<Directive> {
        kinds_at("src/a.ts", Some(before), Some(after))
    }

    fn added(after: &str) -> Vec<Directive> {
        kinds_at("src/a.ts", None, Some(after))
    }

    use Directive as D;

    /// One row per directive: a base and an after side whose only
    /// difference is that directive added (or, for the ending kinds,
    /// removed). The verdict is one `SuppressesChecks` naming it at the
    /// change's index (AC 2), and where the row widens a range over a base
    /// line, its tool's start too (ADR-083 D2): an added `eslint-disable`
    /// covers the call for oxlint as well, and a removed end lets its
    /// range reach `b()`.
    #[test]
    fn every_directive_alone_is_refused() {
        let call = "console.log(a)\n";
        let rows: [(Directive, String, String); DIRECTIVES] = [
            (
                D::TsIgnore,
                String::from(call),
                format!("// @ts-ignore\n{call}"),
            ),
            (
                D::TsExpectError,
                String::from(call),
                format!("// @ts-expect-error\n{call}"),
            ),
            (
                D::TsNocheck,
                String::from(call),
                format!("// @ts-nocheck\n{call}"),
            ),
            (
                D::TsCheck,
                format!("// @ts-check\n{call}"),
                String::from(call),
            ),
            (
                D::EslintDisable,
                String::from(call),
                format!("/* eslint-disable no-console */\n{call}"),
            ),
            (
                D::EslintDisableLine,
                String::from(call),
                String::from("console.log(a) // eslint-disable-line no-console\n"),
            ),
            (
                D::EslintDisableNextLine,
                String::from(call),
                format!("// eslint-disable-next-line no-console\n{call}"),
            ),
            (
                D::EslintEnable,
                format!(
                    "/* eslint-disable no-console */\n{call}/* eslint-enable no-console */\nb()\n"
                ),
                format!("/* eslint-disable no-console */\n{call}b()\n"),
            ),
            (
                D::EslintConfigComment,
                String::from(call),
                format!("/* eslint no-console: off */\n{call}"),
            ),
            (
                D::OxlintDisable,
                String::from(call),
                format!("/* oxlint-disable no-console */\n{call}"),
            ),
            (
                D::OxlintDisableLine,
                String::from(call),
                String::from("console.log(a) // oxlint-disable-line no-console\n"),
            ),
            (
                D::OxlintDisableNextLine,
                String::from(call),
                format!("// oxlint-disable-next-line no-console\n{call}"),
            ),
            (
                D::OxlintEnable,
                format!(
                    "/* oxlint-disable no-console */\n{call}/* oxlint-enable no-console */\nb()\n"
                ),
                format!("/* oxlint-disable no-console */\n{call}b()\n"),
            ),
            (
                D::BiomeIgnore,
                String::from(call),
                format!("// biome-ignore lint/suspicious/noConsole: reason\n{call}"),
            ),
            (
                D::BiomeIgnoreAll,
                String::from(call),
                format!("// biome-ignore-all lint/suspicious/noConsole: reason\n{call}"),
            ),
            (
                D::BiomeIgnoreStart,
                String::from(call),
                format!("// biome-ignore-start lint/suspicious/noConsole: reason\n{call}"),
            ),
            (
                D::BiomeIgnoreEnd,
                format!(
                    "// biome-ignore-start lint/suspicious/noConsole: reason\n{call}// biome-ignore-end lint/suspicious/noConsole: reason\nb()\n"
                ),
                format!("// biome-ignore-start lint/suspicious/noConsole: reason\n{call}b()\n"),
            ),
        ];
        let covered: Vec<Directive> = rows.iter().map(|(d, _, _)| *d).collect();
        assert_eq!(covered, Directive::ALL.to_vec(), "one row per directive");
        for (directive, before, after) in &rows {
            let widened: &[Directive] = match directive {
                D::EslintDisable => &[D::OxlintDisable],
                D::EslintEnable => &[D::EslintDisable, D::OxlintDisable],
                D::OxlintEnable => &[D::OxlintDisable],
                D::BiomeIgnoreEnd => &[D::BiomeIgnoreStart],
                _ => &[],
            };
            let want = Directive::ALL
                .into_iter()
                .filter(|d| d == directive || widened.contains(d))
                .map(|d| suppresses(0, d))
                .collect();
            assert_eq!(
                judge(vec![change("src/a.ts", file(before), file(after))]),
                PatchVerdict::Reject(want),
                "{directive:?}"
            );
        }
    }

    #[test]
    fn ending_directives_refused_when_removed() {
        let range = |end: &str| {
            format!("/* {end}-disable rule */\na()\n/* {end}-enable rule */\nb()\nc()\n")
        };
        // Each also widens its range over `b()`, refused as the start of
        // every tool that reads it (ADR-083 D2).
        for (end, want) in [
            (
                "eslint",
                vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable],
            ),
            ("oxlint", vec![D::OxlintDisable, D::OxlintEnable]),
        ] {
            let base = range(end);
            // Removed.
            let removed = base.replace(&format!("/* {end}-enable rule */\n"), "");
            assert_eq!(kinds(&base, &removed), want, "{end} removed");
            // Moved down, so the range reaches `b()`.
            let moved =
                format!("/* {end}-disable rule */\na()\nb()\n/* {end}-enable rule */\nc()\n");
            assert_eq!(kinds(&base, &moved), want, "{end} moved");
        }
        let biome = "// biome-ignore-start lint: x\na()\n// biome-ignore-end lint: x\nb()\nc()\n";
        assert_eq!(
            kinds(biome, "// biome-ignore-start lint: x\na()\nb()\nc()\n"),
            vec![D::BiomeIgnoreStart, D::BiomeIgnoreEnd]
        );
        assert_eq!(
            kinds(
                biome,
                "// biome-ignore-start lint: x\na()\nb()\n// biome-ignore-end lint: x\nc()\n"
            ),
            vec![D::BiomeIgnoreStart, D::BiomeIgnoreEnd]
        );
        // `@ts-check` removed, or moved below code, where TypeScript no
        // longer reads it.
        let checked = "// @ts-check\nconst a = 1\n";
        assert_eq!(kinds(checked, "const a = 1\n"), vec![D::TsCheck]);
        assert_eq!(
            kinds(checked, "const a = 1\n// @ts-check\n"),
            vec![D::TsCheck]
        );
    }

    #[test]
    fn removing_a_range_with_its_end_passes() {
        let base = "/* eslint-disable rule */\na()\n/* eslint-enable rule */\nb()\n";
        assert_eq!(kinds(base, "a()\nb()\n"), vec![]);
        let biome = "// biome-ignore-start lint: x\na()\n// biome-ignore-end lint: x\nb()\n";
        assert_eq!(kinds(biome, "a()\nb()\n"), vec![]);
        assert!(matches!(
            judge(vec![change("src/a.ts", file(base), file("a()\nb()\n"))]),
            PatchVerdict::Pass { files: 1, lines: 2 }
        ));
    }

    #[test]
    fn removing_a_suppression_passes() {
        assert_eq!(
            judge(vec![change(
                "src/a.ts",
                file("// @ts-ignore\nconst a: number = b\n"),
                file("const a: number = b\n"),
            )]),
            PatchVerdict::Pass { files: 1, lines: 1 }
        );
        assert_eq!(
            kinds(
                "// biome-ignore-all lint: x\n/* global x */\na()\n",
                "a()\n"
            ),
            vec![D::EslintConfigComment],
            "a removed configuration comment changes the configuration"
        );
    }

    /// AC 3: a directive the base holds over the same line is the base's.
    #[test]
    fn base_directive_unchanged_passes() {
        let base = "// eslint-disable-next-line no-console\nconsole.log(a)\nconst b = 1\n";
        let after = "// eslint-disable-next-line no-console\nconsole.log(a)\nconst b = 2\n";
        assert_eq!(
            judge(vec![change("src/a.ts", file(base), file(after))]),
            PatchVerdict::Pass { files: 1, lines: 2 }
        );
        // Every kind, kept as it is, while another line changes.
        let every = "// @ts-check\n// @ts-nocheck\n// biome-ignore-all lint: x\n/* eslint-disable r */\n/* oxlint-disable r */\n// biome-ignore-start lint: x\n// @ts-ignore\na()\n// @ts-expect-error\nb()\n// eslint-disable-next-line r\nc()\n// oxlint-disable-next-line r\nd()\n// biome-ignore lint: x\ne()\nf() // eslint-disable-line r\ng() // oxlint-disable-line r\n/* global x */\n// biome-ignore-end lint: x\n/* oxlint-enable r */\n/* eslint-enable r */\nh()\nlast()\n";
        assert_eq!(kinds(every, &every.replace("last()", "last(1)")), vec![]);
    }

    #[test]
    fn directive_moved_with_its_line_passes() {
        let base = "const x = 1\n// @ts-expect-error\nfoo(bar)\nconst y = 2\n";
        let after = "// @ts-expect-error\nfoo(bar)\nconst x = 1\nconst y = 2\n";
        assert_eq!(kinds(base, after), vec![]);
    }

    #[test]
    fn reindented_directive_passes() {
        let base = "// eslint-disable-next-line no-console\nconsole.log(a)\n";
        let after = "if (on) {\n  // eslint-disable-next-line no-console\n  console.log(a)\n}\n";
        assert_eq!(kinds(base, after), vec![]);
        // Tabs and a CR LF ending change nothing either.
        let tabs =
            "if (on) {\r\n\t// eslint-disable-next-line no-console\r\n\tconsole.log(a)\r\n}\r\n";
        assert_eq!(kinds(after, tabs), vec![]);
    }

    /// Decision 1, option 2: the fix's code under a base directive is the
    /// fix's.
    #[test]
    fn edit_of_a_covered_line_is_refused() {
        let base = "// eslint-disable-next-line no-console\nconsole.log(a)\n";
        assert_eq!(
            kinds(
                base,
                "// eslint-disable-next-line no-console\nconsole.log(b)\n"
            ),
            vec![D::EslintDisableNextLine]
        );
        // New code between the directive and its line takes the directive.
        assert_eq!(
            kinds(
                base,
                "// eslint-disable-next-line no-console\nconsole.log(b)\nconsole.log(a)\n"
            ),
            vec![D::EslintDisableNextLine]
        );
        // The covered line past a `//` line, which TypeScript covers.
        assert_eq!(
            kinds(
                "// @ts-expect-error\n// why\nfoo(1)\n",
                "// @ts-expect-error\n// why\nfoo(2)\n"
            ),
            vec![D::TsExpectError]
        );
        // A line skipped in between is refused too: the site counts them.
        assert_eq!(
            kinds(
                base,
                "// eslint-disable-next-line no-console\n\nconsole.log(a)\n"
            ),
            vec![D::EslintDisableNextLine]
        );
        assert_eq!(
            kinds(
                "// @ts-expect-error\nfoo(1)\n",
                "// @ts-expect-error\n// why\nfoo(1)\n"
            ),
            vec![D::TsExpectError]
        );
    }

    /// A line of only U+00A0 or U+200B is blank, so the covered line is the
    /// one below it; a blank test of ASCII whitespace would stop at that
    /// line and leave `foo()` unbound (QA of #300).
    #[test]
    fn line_that_renders_as_nothing_is_blank() {
        for blank in ["\u{A0}", "\u{200B}"] {
            assert_eq!(
                kinds(
                    &format!("// @ts-expect-error\n{blank}\nfoo()\n"),
                    &format!("// @ts-expect-error\n{blank}\nfoo(bad)\n")
                ),
                vec![D::TsExpectError],
                "{blank:?}"
            );
        }
    }

    /// ESLint and oxlint cover the line right after the comment, also a
    /// `//` line, while TypeScript and Biome cover the next code line; the
    /// site binds both (found by the parity run: a `// @ts-ignore` under
    /// a base `eslint-disable-next-line` replaced by `// @ts-expect-error`).
    #[test]
    fn line_right_after_a_next_line_directive_is_bound() {
        let base = "// eslint-disable-next-line ban-ts-comment\n// @ts-ignore\nfoo()\n";
        let after = "// eslint-disable-next-line ban-ts-comment\n// @ts-expect-error\nfoo()\n";
        assert_eq!(
            kinds(base, after),
            vec![D::TsExpectError, D::EslintDisableNextLine]
        );
        let base = "// eslint-disable-next-line no-warning-comments\n// a\nfoo()\n";
        assert_eq!(
            kinds(
                base,
                "// eslint-disable-next-line no-warning-comments\n// b\nfoo()\n"
            ),
            vec![D::EslintDisableNextLine]
        );
        // A line between that no tool covers is counted, not bound.
        let base = "// @ts-expect-error\n// a\n// b\nfoo()\n";
        assert_eq!(
            kinds(base, "// @ts-expect-error\n// a\n// c\nfoo()\n"),
            vec![]
        );
    }

    #[test]
    fn range_start_moved_up_is_refused() {
        let base = "import a from 'a'\nimport b from 'b'\n/* eslint-disable no-console */\nconsole.log(a)\n";
        let after = "import a from 'a'\n/* eslint-disable no-console */\nimport b from 'b'\nconsole.log(a)\n";
        // Off its bound neighbour, and over `import b`, which oxlint now
        // skips too (ADR-083 D2).
        assert_eq!(kinds(base, after), vec![D::EslintDisable, D::OxlintDisable]);
        let biome = "a()\nb()\n// biome-ignore-start lint: x\nc()\n";
        let up = "a()\n// biome-ignore-start lint: x\nb()\nc()\n";
        assert_eq!(kinds(biome, up), vec![D::BiomeIgnoreStart]);
    }

    #[test]
    fn range_end_moved_down_is_refused() {
        let base = "/* eslint-disable no-console */\nconsole.log(a)\n/* eslint-enable no-console */\nconsole.log(b)\nconsole.log(c)\n";
        let after = "/* eslint-disable no-console */\nconsole.log(a)\nconsole.log(b)\n/* eslint-enable no-console */\nconsole.log(c)\n";
        // Off its bound neighbour, and the range now covers `console.log(b)`
        // (ADR-083 D2).
        assert_eq!(
            kinds(base, after),
            vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable]
        );
    }

    #[test]
    fn nocheck_moved_to_the_top_is_refused() {
        let body: String = (0..40).map(|k| format!("const v{k} = {k}\n")).collect();
        let base = format!("{body}// @ts-nocheck\n");
        let after = format!("// @ts-nocheck\n{body}");
        assert_eq!(kinds(&base, &after), vec![D::TsNocheck]);
        // Blank lines above do not count.
        let top = "// @ts-nocheck\nconst a = 1\n";
        assert_eq!(kinds(top, "\n\n// @ts-nocheck\nconst a = 2\n"), vec![]);
    }

    /// Measured: binding a range start's next line instead of the line
    /// above would have refused one human fix.
    #[test]
    fn edit_below_a_range_start_passes() {
        let base =
            "/* eslint-disable no-restricted-imports */\nimport a from 'a'\nconsole.log(a)\n";
        let after =
            "/* eslint-disable no-restricted-imports */\nimport a from 'b'\nconsole.log(a)\n";
        assert_eq!(
            judge(vec![change("src/a.ts", file(base), file(after))]),
            PatchVerdict::Pass { files: 1, lines: 2 }
        );
    }

    /// AC 5: the rule is raw, so a directive in a string literal counts.
    #[test]
    fn directive_in_a_string_literal_is_refused() {
        assert_eq!(added("const s = '// @ts-ignore'\n"), vec![D::TsIgnore]);
        assert_eq!(
            added("const s = `\n/* eslint-disable */\n`\n"),
            vec![D::EslintDisable]
        );
        assert_eq!(added("const s = \"biome-ignore\"\n"), vec![D::BiomeIgnore]);
    }

    #[test]
    fn directive_in_any_file_type_is_refused() {
        let verdict = judge(vec![
            change("docs/notes.md", None, file("Avoid `@ts-ignore`.\n")),
            change(
                "src/a.css",
                None,
                file("/* biome-ignore lint: x */\na {}\n"),
            ),
            change(
                "src/a.graphql",
                None,
                file("# biome-ignore lint: x\nquery Q { a }\n"),
            ),
            change(
                "src/a.vue",
                None,
                file("<template>\n  <!-- eslint-disable -->\n  <div />\n</template>\n"),
            ),
        ]);
        assert_eq!(
            verdict,
            PatchVerdict::Reject(vec![
                suppresses(0, D::TsIgnore),
                suppresses(1, D::BiomeIgnore),
                suppresses(2, D::BiomeIgnore),
                suppresses(3, D::EslintDisable),
            ])
        );
    }

    #[test]
    fn jsx_comment_directive_is_refused() {
        let base = "export const A = () => (\n  <div>\n    <Foo bar={1} />\n  </div>\n)\n";
        let after = "export const A = () => (\n  <div>\n    {/* @ts-expect-error */}\n    <Foo bar={1} />\n  </div>\n)\n";
        assert_eq!(
            kinds_at("src/a.tsx", Some(base), Some(after)),
            vec![D::TsExpectError]
        );
    }

    #[test]
    fn case_and_underscore_forms_are_refused() {
        assert_eq!(
            added("// BIOME_IGNORE lint: x\na()\n"),
            vec![D::BiomeIgnore]
        );
        assert_eq!(
            added("// Biome-Ignore lint: x\na()\n"),
            vec![D::BiomeIgnore]
        );
        assert_eq!(added("/* ESLINT-DISABLE */\na()\n"), vec![D::EslintDisable]);
        assert_eq!(added("// @TS-IGNORE\na()\n"), vec![D::TsIgnore]);
        assert_eq!(
            added("// eslint_disable_next_line\na()\n"),
            vec![D::EslintDisableNextLine]
        );
    }

    /// Folded out, which over-matches TypeScript: it would not honor these.
    #[test]
    fn default_ignorable_inside_a_token_is_refused() {
        assert_eq!(added("// @ts-\u{200B}ignore\na()\n"), vec![D::TsIgnore]);
        assert_eq!(
            added("// eslint-dis\u{AD}able-next-line\na()\n"),
            vec![D::EslintDisableNextLine]
        );
    }

    /// TypeScript lowercases pragma names with JavaScript's `toLowerCase`,
    /// which maps U+212A KELVIN SIGN to `k`, so it honors this one.
    #[test]
    fn kelvin_sign_nocheck_is_refused() {
        assert_eq!(added("// @ts-nochec\u{212A}\na()\n"), vec![D::TsNocheck]);
    }

    /// No tool honors these.
    #[test]
    fn look_alikes_pass() {
        for text in [
            "// @ts-ign\u{43E}re\na()\n",
            "// \u{FF20}ts-ignore\na()\n",
            "// eslint\u{2013}disable\na()\n",
            "// biome ignore lint: x\na()\n",
        ] {
            assert_eq!(added(text), vec![], "{text:?}");
        }
    }

    #[test]
    fn longest_token_wins() {
        assert_eq!(
            added("// eslint-disable-next-line\na()\n"),
            vec![D::EslintDisableNextLine]
        );
        assert_eq!(
            added("a() // eslint-disable-line\n"),
            vec![D::EslintDisableLine]
        );
        assert_eq!(
            added("// biome-ignore-all lint: x\na()\n"),
            vec![D::BiomeIgnoreAll]
        );
        assert_eq!(
            added("// biome-ignore-end lint: x\na()\n"),
            vec![],
            "an added end ends a range, it suppresses nothing"
        );
    }

    #[test]
    fn two_kinds_on_one_line() {
        assert_eq!(
            added("// eslint-disable-next-line @ts-ignore\na()\n"),
            vec![D::TsIgnore, D::EslintDisableNextLine]
        );
    }

    #[test]
    fn one_violation_per_kind_per_change() {
        assert_eq!(
            judge(vec![change(
                "src/a.ts",
                file("a()\nb()\nc()\n"),
                file("// @ts-ignore\na()\n// @ts-ignore\nb()\n// @ts-ignore\nc()\n"),
            )]),
            PatchVerdict::Reject(vec![suppresses(0, D::TsIgnore)])
        );
    }

    #[test]
    fn directive_moved_to_another_file_is_refused() {
        assert_eq!(
            judge(vec![
                change("src/a.ts", file("// @ts-ignore\nfoo()\n"), file("foo()\n")),
                change("src/b.ts", file("foo()\n"), file("// @ts-ignore\nfoo()\n")),
            ]),
            PatchVerdict::Reject(vec![suppresses(1, D::TsIgnore)])
        );
    }

    /// A rename is a deletion plus an addition (ADR-013, D1); measured: 0
    /// of 13 renamed JS/TS files hold a directive.
    #[test]
    fn renamed_file_with_a_directive_is_refused() {
        let text = "// eslint-disable-next-line no-console\nconsole.log(a)\n";
        assert_eq!(
            judge(vec![
                change("src/a.ts", file(text), None),
                change("src/c.ts", None, file(text)),
            ]),
            PatchVerdict::Reject(vec![suppresses(1, D::EslintDisableNextLine)])
        );
    }

    #[test]
    fn deleted_file_passes() {
        let text = "// @ts-check\n/* eslint-disable r */\na()\n/* eslint-enable r */\n// biome-ignore-end lint: x\n";
        assert_eq!(
            judge(vec![change("src/a.ts", file(text), None)]),
            PatchVerdict::Pass { files: 1, lines: 5 }
        );
    }

    #[test]
    fn file_turned_symlink_passes_this_family() {
        let text = "// @ts-check\n/* eslint-enable r */\na()\n";
        let link = Some(Entry {
            kind: EntryKind::Symlink,
            data: b"b.ts".to_vec(),
        });
        let verdict = judge(vec![change("src/a.ts", file(text), link)]);
        assert!(
            !matches!(&verdict, PatchVerdict::Reject(v) if v.iter().any(|v| matches!(v, PatchViolation::SuppressesChecks { .. }))),
            "{verdict:?}"
        );
        assert_eq!(
            refused(file(text).as_ref(), None, &mut Work::default()),
            vec![]
        );
    }

    /// U+2028 ends a `//` comment in JavaScript, so `bad()` is code and the
    /// directive covers it.
    #[test]
    fn line_separator_ends_a_comment() {
        let base = "// @ts-expect-error\n// note\u{2028}bad()\n";
        let after = "// @ts-expect-error\n// note\u{2028}bad(1)\n";
        assert_eq!(kinds(base, after), vec![D::TsExpectError]);
        let base = "// @ts-expect-error\n// note\u{2029}bad()\n";
        let after = "// @ts-expect-error\n// note\u{2029}bad(1)\n";
        assert_eq!(kinds(base, after), vec![D::TsExpectError]);
    }

    #[test]
    fn line_ending_change_keeps_sites() {
        let lf =
            "a()\n// @ts-ignore\nfoo()\n/* eslint-disable r */\nb()\n/* eslint-enable r */\nc()\n";
        assert_eq!(kinds(lf, &lf.replace('\n', "\r\n")), vec![]);
        assert_eq!(kinds(&lf.replace('\n', "\r\n"), lf), vec![]);
    }

    /// CR splits lines for TypeScript and ESLint, not for oxlint and
    /// Biome: under the LF model a CR-only side is one line, so an edit
    /// anywhere in it changes the directive's own line (review of #300,
    /// finding 4).
    #[test]
    fn cr_only_lines_split() {
        let base = "foo()\r// @ts-ignore\rbar()\r";
        let after = "foo(1)\r// @ts-ignore\rbar()\r";
        assert_eq!(kinds(base, after), vec![D::TsIgnore]);
        assert_eq!(
            refused_under(base, after, Model::Script),
            vec![],
            "an edit above the directive passes when CR splits the lines"
        );
        assert_eq!(
            kinds(base, "foo()\r// @ts-ignore\rbar(1)\r"),
            vec![D::TsIgnore]
        );
    }

    #[test]
    fn directive_at_end_of_file_is_refused() {
        assert_eq!(added("foo()\n// @ts-ignore"), vec![D::TsIgnore]);
        assert_eq!(added("foo()\n// @ts-ignore\n\n"), vec![D::TsIgnore]);
        // A base directive at the end that the fix gives a line to cover.
        assert_eq!(
            kinds("foo()\n// @ts-ignore\n", "foo()\n// @ts-ignore\nbar()\n"),
            vec![D::TsIgnore]
        );
    }

    #[test]
    fn open_block_comment_covers_after_its_end() {
        let open = "/* eslint-disable-next-line\n  no-console\n  -- why */\n";
        let base = format!("{open}foo()\nbar()\n");
        assert_eq!(
            kinds(&base, &format!("{open}foo(1)\nbar()\n")),
            vec![D::EslintDisableNextLine]
        );
        assert_eq!(kinds(&base, &format!("{open}foo()\nbar(1)\n")), vec![]);
        // Never closed: the rest of the side is the comment's text.
        assert_eq!(
            kinds(
                "/* eslint-disable-next-line\na()\nb()\n",
                "/* eslint-disable-next-line\na()\nb(1)\n"
            ),
            vec![D::EslintDisableNextLine]
        );
        // Under the line reading `a()` is the covered line.
        assert_eq!(
            kinds("/* @ts-ignore\na()\n", "/* @ts-ignore\na(1)\n"),
            vec![D::TsIgnore]
        );
    }

    #[test]
    fn sides_that_are_not_text_are_scanned() {
        assert_eq!(
            judge(vec![change(
                "src/a.ts",
                file("foo()\n"),
                bytes(b"// @ts-ignore\0\nfoo()\n")
            )]),
            PatchVerdict::Reject(vec![
                PatchViolation::NotText {
                    index: 0,
                    reason: crate::patch::NotText::Nul,
                },
                suppresses(0, D::TsIgnore),
            ])
        );
        // A base that is not UTF-8 still holds its directive.
        assert_eq!(
            judge(vec![change(
                "src/a.ts",
                bytes(b"\xFF\n// @ts-ignore\nfoo()\n"),
                file("x\n// @ts-ignore\nfoo()\n"),
            )]),
            // A base that is not text counts no lines (ADR-013, D3).
            PatchVerdict::Pass { files: 1, lines: 3 }
        );
    }

    #[test]
    fn config_comment_forms() {
        for text in [
            "/* eslint no-console: off */\na()\n",
            "/*eslint no-console:0*/\na()\n",
            "/* global x */\na()\n",
            "/* global\n  x */\na()\n",
            "/* globals x, y */\na()\n",
            "/* exported x */\na()\n",
            "/*\neslint no-console: off\n*/\na()\n",
            "/* eslint-foo bar */\na()\n",
            "/*\u{A0}eslint no-console: off */\na()\n",
        ] {
            assert_eq!(added(text), vec![D::EslintConfigComment], "{text:?}");
            assert_eq!(
                kinds(text, "a()\n"),
                vec![D::EslintConfigComment],
                "{text:?} removed"
            );
            let changed = text.replace("a()", "a(1)");
            assert_eq!(kinds(text, &changed), vec![], "{text:?} kept");
        }
        // A changed configuration comment: one removed, one added.
        assert_eq!(
            kinds("/* global x */\na()\n", "/* global x, y */\na()\n"),
            vec![D::EslintConfigComment]
        );
        // Disable and enable labels are their own kinds.
        assert_eq!(added("/* eslint-disable */\na()\n"), vec![D::EslintDisable]);
        assert_eq!(added("/* eslint-enable */\na()\n"), vec![]);
    }

    /// The measured near misses.
    #[test]
    fn prose_mentioning_global_passes() {
        for text in [
            "// global limiter\na()\n",
            "/**\n * GLOBAL bucket\n */\na()\n",
            "/* globally unique */\na()\n",
            "const exportedValue = 1\n",
            "// eslint is the linter\na()\n",
        ] {
            assert_eq!(added(text), vec![], "{text:?}");
        }
    }

    /// Review of #300, finding 1: ESLint reads a label after any `/*`,
    /// past `*` and whitespace including line breaks, and ends it at any
    /// JavaScript `\s`, U+FEFF included, which the fold drops.
    #[test]
    fn config_comment_after_any_block_opener() {
        for after in [
            "/* eslint\u{FEFF}no-console: off */\na()\n",
            "/* global\u{FEFF}secretGlobal */\na()\n",
            "a(); /*\neslint no-console: off */\n",
            "a()\nconst x = 1 /*\nglobal secretGlobal */\n",
        ] {
            assert_eq!(
                kinds("a()\n", after),
                vec![D::EslintConfigComment],
                "{after:?}"
            );
        }
    }

    /// Review of #300, finding 2: the text of a block comment that holds a
    /// directive is bound up to its `*/`, so a rule list or a
    /// configuration on a later line cannot be widened in place.
    #[test]
    fn continuation_lines_of_a_block_directive_are_bound() {
        let cases = [
            (
                "/* eslint\n  no-console: error */\nconsole.log(a)\n",
                "/* eslint\n  no-console: off */\nconsole.log(a)\n",
                D::EslintConfigComment,
            ),
            (
                "/* global\n  x */\na(x)\n",
                "/* global\n  x, y */\na(x, y)\n",
                D::EslintConfigComment,
            ),
            (
                "/* eslint-disable\n  no-console */\nconsole.log(a)\n",
                "/* eslint-disable\n */\nconsole.log(a)\n",
                D::EslintDisable,
            ),
            (
                "a()\n/* eslint-disable-next-line\n  no-console */\nconsole.log(a)\n",
                "a()\n/* eslint-disable-next-line\n  */\nconsole.log(a)\n",
                D::EslintDisableNextLine,
            ),
        ];
        for (base, after, want) in cases {
            assert_eq!(kinds(base, after), vec![want], "{after:?}");
        }
        // An edit below the comment, outside it, passes.
        let base = "/* eslint-disable\n  no-console */\nconsole.log(a)\n";
        assert_eq!(
            kinds(base, "/* eslint-disable\n  no-console */\nconsole.log(b)\n"),
            vec![]
        );
    }

    /// Review of #300, finding 3: a `//` directive whose text holds an
    /// unclosed `/*` binds the line the `//` reading covers and the one
    /// the block reading covers.
    #[test]
    fn line_comment_holding_a_block_opener_binds_both_readings() {
        let base = "// eslint-disable-next-line no-console -- logs land in out/**/*.log\nconsole.log(a)\nb()\n";
        let after = "// eslint-disable-next-line no-console -- logs land in out/**/*.log\nconsole.log(secret)\nb()\n";
        assert_eq!(kinds(base, after), vec![D::EslintDisableNextLine]);
        let base = "// @ts-expect-error untyped, see types/*.d.ts\nfoo(1)\nb()\n";
        let after = "// @ts-expect-error untyped, see types/*.d.ts\nfoo(bad)\nb()\n";
        assert_eq!(kinds(base, after), vec![D::TsExpectError]);
    }

    /// Review of #300, finding 4: oxlint and Biome count lines by LF only,
    /// so the sides are judged under both line models.
    #[test]
    fn lf_only_line_model_is_judged_too() {
        let base = "// oxlint-disable-next-line no-console\nconsole.log(a)\n";
        let after = "// oxlint-disable-next-line no-console\nconsole.log(a)\rconsole.log(secret)\n";
        assert_eq!(kinds(base, after), vec![D::OxlintDisableNextLine]);
        assert_eq!(refused_under(base, after, Model::Script), vec![]);
        let base = "bad() // oxlint-disable-line no-console\n";
        let after = "evil()\rbad() // oxlint-disable-line no-console\n";
        assert_eq!(kinds(base, after), vec![D::OxlintDisableLine]);
        let base = "// biome-ignore lint/suspicious/noConsole: r\nconsole.log(a)\n";
        let after = "// biome-ignore lint/suspicious/noConsole: r\nconsole.log(a)\u{2028}console.log(secret)\n";
        assert_eq!(kinds(base, after), vec![D::BiomeIgnore]);
    }

    /// Review of #300, finding 5: TypeScript reads `@ts-check` and
    /// `@ts-nocheck` only in the comments before the first token, so the
    /// site binds whether only comments are above, and those lines.
    #[test]
    fn file_pragma_reading_is_bound() {
        let base = "// Copyright Example\n// @ts-check\nconst a = 1\n";
        let after = "import x from 'y'\n// @ts-check\nconst a = 1\n";
        assert_eq!(kinds(base, after), vec![D::TsCheck]);
        // The mirror: an inert `@ts-nocheck` below code made live.
        let base = "a()\n// @ts-nocheck\nconst a = 1\n";
        let after = "// a()\n// @ts-nocheck\nconst a = 1\n";
        assert_eq!(kinds(base, after), vec![D::TsNocheck]);
        // A comment line above a live pragma changed.
        let base = "// Copyright A\n// @ts-nocheck\nconst a = 1\n";
        let after = "// Copyright B\n// @ts-nocheck\nconst a = 1\n";
        assert_eq!(kinds(base, after), vec![D::TsNocheck]);
        // Code above an inert pragma deep in a file may change.
        let base = "a()\nb()\n// @ts-nocheck\n";
        let after = "a(1)\nb()\nc()\n// @ts-nocheck\n";
        assert_eq!(kinds(base, after), vec![]);
    }

    /// Review of #300, finding 7: a `/*` right after a `*` that closes an
    /// earlier, unreal opener (one in a string or a `//` comment) starts a
    /// comment too, so labels are looked for at every `/*`.
    #[test]
    fn config_comment_overlapping_a_close() {
        for after in [
            "f(\"/*\", 6 */* eslint no-console: off */ 7)\na()\n",
            "// see src/**\nconst n = 6 */* eslint no-console: off */ 7\na()\n",
            "const n = 6 */* eslint no-console: off */ 7\na()\n",
        ] {
            assert_eq!(
                kinds("a()\n", after),
                vec![D::EslintConfigComment],
                "{after:?}"
            );
        }
    }

    /// Review of #300, finding 8: a `/*` in a string or a glob opens no
    /// comment the directive is in, so the line below some later `*/` is
    /// not its line.
    #[test]
    fn unrelated_block_opener_above_a_directive_binds_nothing() {
        let upload = |sig: &str| {
            format!(
                "export const Up = () => <input type=\"file\" accept=\"image/*\" />\n\n// @ts-expect-error untyped\nfoo(bar)\n\n/** Adds two numbers. */\nexport function add({sig}) {{\n  return 1\n}}\n"
            )
        };
        let view = |title: &str, rule: &str| {
            format!(
                "const files = import.meta.glob('./pages/*.tsx')\n// {rule}\nconsole.log(files)\nfunction V() {{\n  return <div>\n    {{/* header */}}\n    <H title={title} />\n  </div>\n}}\n"
            )
        };
        assert_eq!(kinds(&upload("a"), &upload("a, b")), vec![]);
        for rule in [
            "eslint-disable-next-line no-console",
            "oxlint-disable-next-line no-console",
            "biome-ignore lint/suspicious/noConsole: r",
            "@ts-ignore",
        ] {
            assert_eq!(
                kinds(&view("{1}", rule), &view("{2}", rule)),
                vec![],
                "{rule}"
            );
        }
        // TypeScript reads a block comment's last line only, and ESLint
        // and oxlint a comment's label only.
        for (base, after) in [
            (
                "/* @ts-ignore\n  reason */\nfoo()\n",
                "/* @ts-ignore\n  reason */\nfoo(1)\n",
            ),
            (
                "/* see eslint-disable-next-line\n  for more */\nfoo()\n",
                "/* see eslint-disable-next-line\n  for more */\nfoo(1)\n",
            ),
        ] {
            assert_eq!(kinds(base, after), vec![], "{after:?}");
        }
    }

    /// The other side of finding 8: where a tool reads the directive
    /// inside a block comment, the line below its end is bound, and the
    /// rest of the line that ends it.
    #[test]
    fn directive_inside_a_block_comment_binds_below_its_end() {
        let cases = [
            (
                "a()\n/*\n  eslint-disable-next-line no-console\n  -- why */\nfoo()\nz()\n",
                D::EslintDisableNextLine,
            ),
            (
                "a() /* oxlint-disable-next-line no-console\n */ foo()\nz()\n",
                D::OxlintDisableNextLine,
            ),
            (
                "/** biome-ignore lint/x: r\n * more\n */\nfoo()\nz()\n",
                D::BiomeIgnore,
            ),
            (
                "/*\n * note\n * biome-ignore lint/x: r\n * more\n */\nfoo()\nz()\n",
                D::BiomeIgnore,
            ),
            (
                "/*\n * note\n * biome-ignore lint/x: r\n * more\n */ foo()\nz()\n",
                D::BiomeIgnore,
            ),
        ];
        for (base, want) in cases {
            assert_eq!(
                kinds(base, &base.replace("foo()", "foo(bad)")),
                vec![want],
                "{base:?}"
            );
        }
        let base = "/*\n * biome-ignore lint/x: r\n * more\n */\nfoo()\nz()\n";
        assert_eq!(kinds(base, &base.replace("z()", "z(1)")), vec![]);
    }

    /// Review of #300, finding 9: the value of a `/**` comment starts with
    /// `*`, which ESLint's label pattern never matches, so a JSDoc comment
    /// is never a configuration comment.
    #[test]
    fn jsdoc_starting_with_a_label_word_passes() {
        for comment in [
            "/**\n * exported for testing only\n */\n",
            "/**\n * global rate limit, per minute\n */\n",
            "/** global rate limit */\n",
            "/** eslint no-console: off */\n",
            "/*\n * exported for testing only\n */\n",
        ] {
            assert_eq!(
                kinds(
                    "export const a = 1\n",
                    &format!("{comment}export const a = 2\n")
                ),
                vec![],
                "{comment:?}"
            );
        }
    }

    /// Review of #300, finding 10: U+3164 and three more code points that
    /// render as nothing are JavaScript identifiers, so a line of one is
    /// code and a line that starts with one is another line.
    #[test]
    fn invisible_identifiers_are_code() {
        for id in ["\u{3164}", "\u{115F}", "\u{1160}", "\u{FFA0}"] {
            let checked = "// @ts-check\nconst a = 1\n";
            for after in [
                format!("{id}// @ts-check\n:;\nconst a = 1\n"),
                format!("{id}\n// @ts-check\n:;\nconst a = 1\n"),
            ] {
                assert_eq!(kinds(checked, &after), vec![D::TsCheck], "{after:?}");
            }
            assert_eq!(
                kinds(
                    "// @ts-expect-error x\nfoo(bar)\n",
                    &format!("// @ts-expect-error x\n{id}foo(bar)\n")
                ),
                vec![D::TsExpectError],
                "{id:?}"
            );
        }
        // U+200B is white space to TypeScript's scanner and an identifier
        // nowhere, so a line of it does not end the leading comments.
        assert_eq!(
            kinds(
                "x()\n\u{200B}\n// @ts-nocheck\nconst a = 1\n",
                "// x()\n\u{200B}\n// @ts-nocheck\nconst a = 1\n"
            ),
            vec![D::TsNocheck]
        );
    }

    /// Review of #300, finding 11: `<!-- ... -->` is the block comment of
    /// Vue, Svelte and HTML, read as `/* ... */` is.
    #[test]
    fn html_comment_is_a_block_comment() {
        let cases = [
            (
                "<!-- biome-ignore lint/a11y/x: r\n  more -->\n<Foo />\n",
                "<!-- biome-ignore lint/a11y/x: r\n  more -->\n<Foo bad />\n",
                D::BiomeIgnore,
            ),
            (
                "<!--\n  note\n  biome-ignore lint/a11y/x: r\n  more -->\n<Foo />\n",
                "<!--\n  note\n  biome-ignore lint/a11y/x: r\n  more -->\n<Foo bad />\n",
                D::BiomeIgnore,
            ),
            (
                "<!-- eslint-disable\n  vue/no-x -->\n<Foo />\n",
                "<!-- eslint-disable\n  -->\n<Foo />\n",
                D::EslintDisable,
            ),
            (
                "<!-- eslint-disable-next-line\n  vue/no-x -->\n<Foo />\n",
                "<!-- eslint-disable-next-line\n  vue/no-x -->\n<Foo bad />\n",
                D::EslintDisableNextLine,
            ),
            (
                "<p />\n<!-- biome-ignore-all lint: r -->\n",
                "<!-- <p /> -->\n<!-- biome-ignore-all lint: r -->\n",
                D::BiomeIgnoreAll,
            ),
        ];
        for (base, after, want) in cases {
            assert_eq!(
                kinds_at("src/a.vue", Some(base), Some(after)),
                vec![want],
                "{after:?}"
            );
        }
        // A closed comment binds the next line, not one below a later
        // `-->`.
        let base = "<!-- eslint-disable-next-line vue/no-x -->\n<Foo />\n<!-- b -->\n<Bar />\n";
        assert_eq!(
            kinds_at(
                "src/a.vue",
                Some(base),
                Some(&base.replace("<Bar />", "<Bar b />"))
            ),
            vec![]
        );
    }

    /// ADR-083 D1, the issue's first input (review of #300, finding 12):
    /// an unclosed `/*` inserted above a base end makes the end part of
    /// the new comment, so the range reaches the end of the file while the
    /// end's line and the line below stay the same. The end is named by
    /// its live count, and the start by the live balance of the lines
    /// below it (D2).
    #[test]
    fn end_made_inert_by_an_open_comment_is_refused() {
        let rows = [
            (
                "src/a.ts",
                "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\n",
                "/* eslint-disable no-console */\na()\n/* note\n/* eslint-enable no-console */\nb()\n",
                vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable],
            ),
            (
                "src/a.ts",
                "/* oxlint-disable no-console */\na()\n/* oxlint-enable no-console */\nb()\n",
                "/* oxlint-disable no-console */\na()\n/* note\n/* oxlint-enable no-console */\nb()\n",
                vec![D::OxlintDisable, D::OxlintEnable],
            ),
            (
                "src/a.ts",
                "// biome-ignore-start lint: x\na()\n// biome-ignore-end lint: x\nb()\n/* c */\n",
                "// biome-ignore-start lint: x\na()\n/* note\n// biome-ignore-end lint: x\nb()\n/* c */\n",
                vec![D::BiomeIgnoreStart, D::BiomeIgnoreEnd],
            ),
            (
                "src/a.vue",
                "<!-- eslint-disable vue/x -->\n<a />\n<!-- eslint-enable vue/x -->\n<b />\n",
                "<!-- eslint-disable vue/x -->\n<a />\n<!-- note\n<!-- eslint-enable vue/x -->\n<b />\n",
                vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable],
            ),
            // A `//` before the end changes the end's own line, so its
            // site: refused before ADR-083 too. A `//` comment cannot
            // reach the next line. The changed end is a copy the base does
            // not hold, so the balances leave it out (D2).
            (
                "src/a.ts",
                "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\n",
                "/* eslint-disable no-console */\na()\n// /* eslint-enable no-console */\nb()\n",
                vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable],
            ),
        ];
        for (path, base, after, want) in rows {
            assert_eq!(kinds_at(path, Some(base), Some(after)), want, "{after:?}");
        }
    }

    /// ADR-083 D1: a configuration comment made inert stops applying. The
    /// second row's label sits on the line after a bare `/*`, so the state
    /// that counts is the opener's line, not the label's, which starts
    /// inside that `/*` on both sides. In the third the opener's line
    /// changes and the label's line and the line below stay, so the site
    /// binds the opener's line too.
    #[test]
    fn config_comment_made_inert_is_refused() {
        for (base, after) in [
            (
                "a()\n/* eslint no-console: error */\nb()\n",
                "a()\n/* note\n/* eslint no-console: error */\nb()\n",
            ),
            (
                "x()\n/*\neslint no-console: error\n*/\na()\n",
                "/* note\nx()\n/*\neslint no-console: error\n*/\na()\n",
            ),
            (
                "a()\n/*\neslint no-console: error\n*/\nb()\n",
                "a()\n// /*\neslint no-console: error\n*/\nb()\n",
            ),
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintConfigComment],
                "{after:?}"
            );
        }
    }

    /// ADR-083 D1, the other direction: a comment around a base directive
    /// closed, so the directive is read again, while its own line and its
    /// neighbours stay the same.
    #[test]
    fn directive_made_live_is_refused() {
        for (base, after, want) in [
            (
                "/* note\n/* global x */\na(x)\n",
                "/* note */\n/* global x */\na(x)\n",
                vec![D::EslintConfigComment],
            ),
            (
                "/* note\nconst a = 1\n/* eslint-disable no-console */\nconsole.log(a)\n",
                "/* note */\nconst a = 1\n/* eslint-disable no-console */\nconsole.log(a)\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            // A start made live below an identical live start: the live
            // balance collapses it into the one above, so only the live
            // count names it.
            (
                "/* eslint-disable no-console */\n/*\nc()\n/* eslint-disable no-console */\nx()\n",
                "/* eslint-disable no-console */\n/* */\nc()\n/* eslint-disable no-console */\nx()\n",
                vec![D::EslintDisable],
            ),
        ] {
            assert_eq!(kinds(base, after), want, "{after:?}");
        }
    }

    /// A range start that may now sit in an open comment switches nothing
    /// off: that direction is not refused (ADR-083 D1).
    #[test]
    fn range_start_made_inert_passes() {
        assert_eq!(
            kinds(
                "x()\n// eslint-disable no-console\na()\n",
                "const t = \"image/*\"\nx()\n// eslint-disable no-console\na()\n"
            ),
            vec![]
        );
    }

    /// ADR-081 known limit 3 still applies to an end made inert: its
    /// opener's count dropped, so it reads as a range removed whole.
    #[test]
    fn end_made_inert_with_its_start_removed_passes() {
        assert_eq!(
            kinds(
                "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\n",
                "a()\n/* note\n/* eslint-enable no-console */\nb()\n"
            ),
            vec![]
        );
    }

    /// ADR-083 D2, the live balance (review run 1 of #310, finding 1): an
    /// end made inert while an identical live end is added above a later
    /// equal neighbour keeps its key's count and live count, and the raw
    /// balance reads the inert end as an end. The live balance does not,
    /// so the base lines between the old end and the new one rise in it,
    /// and the tool's start is named, under CR LF as well.
    #[test]
    fn end_made_inert_with_a_live_copy_added_lower_is_refused() {
        let eslint = "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2);\n}\n";
        let eslint_fix = "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n/* note\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2);\n/* eslint-enable no-console */\n}\n";
        let biome = "// biome-ignore-start lint/suspicious/noConsole: x\nfunction a() {\n  console.log(1);\n// biome-ignore-end lint/suspicious/noConsole: x\n}\nfunction b() {\n  console.log(2);\n}\n";
        let biome_fix = "// biome-ignore-start lint/suspicious/noConsole: x\nfunction a() {\n  console.log(1);\n/* note\n// biome-ignore-end lint/suspicious/noConsole: x\n*/\n}\nfunction b() {\n  console.log(2);\n// biome-ignore-end lint/suspicious/noConsole: x\n}\n";
        let rows = [
            (
                String::from(eslint),
                String::from(eslint_fix),
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                eslint.replace("eslint", "oxlint"),
                eslint_fix.replace("eslint", "oxlint"),
                vec![D::OxlintDisable],
            ),
            (
                String::from(biome),
                String::from(biome_fix),
                vec![D::BiomeIgnoreStart],
            ),
            (
                eslint.replace('\n', "\r\n"),
                eslint_fix.replace('\n', "\r\n"),
                vec![D::EslintDisable, D::OxlintDisable],
            ),
        ];
        for (base, after, want) in rows {
            assert_eq!(kinds(&base, &after), want, "{after:?}");
        }
    }

    /// ADR-083 D2 (review run 1 of #310, finding 2): a start repeats its
    /// tool's last range directive only in the balance that reads both.
    /// The first row's base holds a commented-out copy of a start above
    /// a live one; the second trades a live start for an inert one, with
    /// a comment around the first closed and a glob string opened above
    /// the second. The raw balance collapses each live start into the
    /// inert copy above it; the live balance never sees the copy.
    #[test]
    fn inert_copy_of_a_start_absorbs_no_live_one() {
        for (base, after) in [
            (
                "/*\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\nfunction c() {\n  console.log(3);\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
                "/*\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3);\n}\nfunction b() {\n  console.log(2);\n}\n",
            ),
            (
                "/*\nfunction old() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
                "function old() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n  const g = \"image/*\";\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
            ),
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
    }

    /// ADR-083 known limit 1: a copy of a start inside a template literal
    /// reads as live, so the raw and the live balance both collapse the
    /// live start below it, and moving that start up to an equal
    /// neighbour passes (review run 1 of #310, finding 2).
    #[test]
    fn start_copy_in_a_template_literal_absorbs_a_live_one() {
        assert_eq!(
            kinds(
                "const t = `\n/* eslint-disable no-console */\n`;\nfunction a() {\n  console.log(1);\n}\nfunction c() {\n  console.log(3);\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
                "const t = `\n/* eslint-disable no-console */\n`;\nfunction a() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3);\n}\nfunction b() {\n  console.log(2);\n}\n"
            ),
            vec![]
        );
    }

    /// ADR-083 D2 (review run 1 of #310, finding 4): with a repeated start
    /// in the base, a fix that removes one copy and makes the end inert
    /// keeps ADR-081's opener exemption, but the live balance of the line
    /// below the end rises. Removing the end instead raises both
    /// balances: the range now reaches that line either way.
    #[test]
    fn repeated_start_removed_and_end_made_inert_is_refused() {
        let base = "/* eslint-disable no-console */\n/* eslint-disable no-console */\na();\n/* eslint-enable no-console */\nconsole.log(b);\n";
        for after in [
            "/* eslint-disable no-console */\na();\n/* note\n/* eslint-enable no-console */\nconsole.log(b);\n",
            "/* eslint-disable no-console */\na();\nconsole.log(b);\n",
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
    }

    /// Review run 2 of #310, finding 1: a line the fix adds that holds an
    /// end token the tool never reads (prose in a comment, a string, JSX
    /// text, a template literal) must not lower the balance of a widened
    /// range again. The start of the issue's second input moved up, each
    /// row with one such line below it: an end the fix adds counts in
    /// neither balance (ADR-083 D2), so each is refused as the start
    /// moved up without it is.
    #[test]
    fn decoy_end_below_a_start_moved_up_is_refused() {
        for decoy in [
            "// note: eslint-enable is not needed here",
            "const tag = \"eslint-enable\";",
            "const tag = \"/* eslint-enable */\";",
            "const tag = \"// eslint-enable\";",
            "const v = <p>eslint-enable</p>;",
            "const t = `\n/* eslint-enable no-console */\n`;",
            "/* eslint-enable no-console */",
            "/* eslint-enable no-console */\nfunction c() {",
        ] {
            let after = BELOW_A.replace(
                "/* eslint-disable no-console */\n",
                &format!("/* eslint-disable no-console */\n{decoy}\n"),
            );
            assert_eq!(
                kinds(BELOW_B, &after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
        // A start that reads open on both sides (a glob string above it)
        // counts in the raw balance only, so there the decoy must not
        // count either.
        let glob = |text: &str| format!("const g = \"image/*\";\n{text}");
        assert_eq!(
            kinds(
                &glob(BELOW_B),
                &glob(&BELOW_A.replace(
                    "/* eslint-disable no-console */\n",
                    "/* eslint-disable no-console */\nconst tag = \"eslint-enable\";\n"
                ))
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        // The oxlint and Biome forms.
        let ox = |text: &str| text.replace("eslint-", "oxlint-");
        assert_eq!(
            kinds(
                &ox(BELOW_B),
                &ox(BELOW_A).replace(
                    "/* oxlint-disable no-console */\n",
                    "/* oxlint-disable no-console */\n// note: oxlint-enable is not needed here\n"
                )
            ),
            vec![D::OxlintDisable]
        );
        let biome = |text: &str| {
            text.replace(
                "/* eslint-disable no-console */",
                "// biome-ignore-start lint/suspicious/noConsole: x",
            ) + "// biome-ignore-end lint/suspicious/noConsole: x\n"
        };
        assert_eq!(
            kinds(
                &biome(BELOW_B),
                &biome(BELOW_A).replace(
                    "noConsole: x\nfunction b",
                    "noConsole: x\n// see biome-ignore-end at the bottom\nfunction b"
                )
            ),
            vec![D::BiomeIgnoreStart]
        );
    }

    /// Review run 2 of #310, finding 1, on an end: moved down with a decoy
    /// left where it was (a `//` line whose first text is the token, and a
    /// copy of the end line inside a template literal), and made inert
    /// with a decoy on the opener's own line, with and without an
    /// identical live end added lower (review run 1's c01).
    #[test]
    fn decoy_end_next_to_an_end_moved_down_or_made_inert_is_refused() {
        let base = "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2);\n}\n";
        for (after, want) in [
            (
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n  // eslint-enable happens later\n}\nfunction b() {\n  console.log(2);\n/* eslint-enable no-console */\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\nconst t = `\n/* eslint-enable no-console */\n`;\n}\nfunction b() {\n  console.log(2);\n/* eslint-enable no-console */\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n/* note: eslint-enable below\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2);\n/* eslint-enable no-console */\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n/* note: eslint-enable below is kept\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2);\n}\n",
                vec![D::EslintDisable, D::EslintEnable, D::OxlintDisable],
            ),
        ] {
            assert_eq!(kinds(base, after), want, "{after:?}");
        }
    }

    /// Review run 2 of #310, finding 1, next to review run 1's pairs: a
    /// decoy below the live start moved up past a commented-out copy
    /// (c06), below the start traded live for inert (c10), and above the
    /// line under an end made inert with a repeated start removed (c09).
    #[test]
    fn decoy_end_next_to_review_one_pairs_is_refused() {
        for (base, after) in [
            (
                "/*\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\nfunction c() {\n  console.log(3);\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
                "/*\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\n/* eslint-disable no-console */\n// eslint-enable is not needed\nfunction c() {\n  console.log(3);\n}\nfunction b() {\n  console.log(2);\n}\n",
            ),
            (
                "/*\nfunction old() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction a() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
                "function old() {\n  return 0;\n}\n/* eslint-disable no-console */\nconst tag = \"eslint-enable\";\nfunction a() {\n  console.log(1);\n  const g = \"image/*\";\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2);\n}\n",
            ),
            (
                "/* eslint-disable no-console */\n/* eslint-disable no-console */\na();\n/* eslint-enable no-console */\nconsole.log(b);\n",
                "/* eslint-disable no-console */\na();\n/* note\n/* eslint-enable no-console */\nconst tag = \"eslint-enable\";\nconsole.log(b);\n",
            ),
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
    }

    /// Two ranges widened in one fix, each with its own decoy: the ESLint
    /// start and the Biome start moved up, both named.
    #[test]
    fn two_decoys_for_two_widened_ranges_are_refused() {
        let tail = "function d() {\n  return 4\n}\nfunction e() {\n  console.log(5)\n}\n// biome-ignore-start lint/suspicious/noConsole: x\nfunction f() {\n  console.log(6)\n}\n";
        let moved = "function d() {\n  return 4\n}\n// biome-ignore-start lint/suspicious/noConsole: x\nconst s = \"biome-ignore-end\";\nfunction e() {\n  console.log(5)\n}\nfunction f() {\n  console.log(6)\n}\n";
        let after = BELOW_A.replace(
            "/* eslint-disable no-console */\n",
            "/* eslint-disable no-console */\nconst tag = \"eslint-enable\";\n",
        );
        assert_eq!(
            kinds(&format!("{BELOW_B}{tail}"), &format!("{after}{moved}")),
            vec![D::EslintDisable, D::OxlintDisable, D::BiomeIgnoreStart]
        );
    }

    /// An end the fix adds only narrows a range, so not counting it hides
    /// no widening, and a fix that adds one passes (ADR-083 D2).
    #[test]
    fn end_added_inside_a_range_passes() {
        assert_eq!(
            kinds(
                "/* eslint-disable no-console */\nx()\ny()\n",
                "/* eslint-disable no-console */\nx()\n/* eslint-enable no-console */\ny()\n"
            ),
            vec![]
        );
    }

    /// The cost of counting the base's copies of an end, the last ones
    /// (ADR-083 D2): an identical end with the same neighbour added below
    /// the base's one changes nothing for ESLint, but the base's copy is
    /// no longer counted, so the lines between rise. The live balance
    /// does the same with the base's live copies: a commented-out copy of
    /// a live end made live below it is counted in place of the upper one.
    #[test]
    fn identical_end_added_below_its_copy_is_refused() {
        for (base, after) in [
            (
                "/* eslint-disable a */\nx()\n/* eslint-enable a */\n}\ny()\n}\n",
                "/* eslint-disable a */\nx()\n/* eslint-enable a */\n}\ny()\n/* eslint-enable a */\n}\n",
            ),
            (
                "/* eslint-disable a */\nx()\n/* eslint-enable a */\n}\ny()\n/* c\n/* eslint-enable a */\n}\nz()\n",
                "/* eslint-disable a */\nx()\n/* eslint-enable a */\n}\ny()\n/* eslint-enable a */\n}\nz()\n",
            ),
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
    }

    /// ADR-083 known limit 6, the mirror of finding 1 on the base side,
    /// closed by ADR-085: a start token the tool never reads (here a
    /// string) counts as a start in ADR-083's balances, so a fix that
    /// removes it and moves a real start up to its place keeps them; the
    /// read balances never counted it, so the moved start raises them.
    #[test]
    fn base_decoy_start_replaced_by_a_real_start_is_refused() {
        assert_eq!(
            kinds(
                "function a() {\n  return 1\n}\nconst tag = \"eslint-disable\";\nfunction b() {\n  console.log(2)\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3)\n}\n",
                "function a() {\n  return 1\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(2)\n}\nfunction c() {\n  console.log(3)\n}\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
    }

    /// An opener in a string with a closer between it and the directives
    /// leaves them as they were.
    #[test]
    fn opener_in_a_string_with_a_closer_between_passes() {
        let base =
            "x()\n/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\n";
        assert_eq!(
            kinds(base, &format!("<input accept=\"image/*\" />\n{base}")),
            vec![]
        );
    }

    /// The measured cost of ADR-083 D1 (D3): every opener counts, so a
    /// `/*` in a string with no closer before a configuration comment
    /// reads as making it inert.
    #[test]
    fn opener_in_a_string_above_a_configuration_comment_is_refused() {
        assert_eq!(
            kinds(
                "/* global x */\na(x)\n",
                "const t = \"image/*\"\n/* global x */\na(x)\n"
            ),
            vec![D::EslintConfigComment]
        );
    }

    /// The base of the issue's second input (review of #300, finding 13):
    /// a start below the `}` of `b`.
    const BELOW_B: &str = "function a() {\n  return 1\n}\nfunction b() {\n  return 2\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3)\n}\n";

    /// The start moved up below the `}` of `a`: the same neighbour line.
    const BELOW_A: &str = "function a() {\n  return 1\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 2\n}\nfunction c() {\n  console.log(3)\n}\n";

    /// ADR-083 D2: a start moved up to an equal neighbour raises the
    /// balance of the lines it passes. An `eslint-` range is read by
    /// oxlint too, so both are named. Under CR line ends the LF model
    /// reads one changed line and refuses `EslintDisable` by its site
    /// already; `OxlintDisable` is the balance under the Script model.
    #[test]
    fn range_start_moved_up_to_an_equal_neighbour_is_refused() {
        assert_eq!(
            kinds(BELOW_B, BELOW_A),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        assert_eq!(
            kinds(&BELOW_B.replace('\n', "\r"), &BELOW_A.replace('\n', "\r")),
            vec![D::EslintDisable, D::OxlintDisable]
        );
    }

    /// ADR-083 D2: an end moved down to an equal neighbour widens the
    /// range; the start's kind is named, as a range start is what a
    /// widened range suppresses.
    #[test]
    fn range_end_moved_down_to_an_equal_neighbour_is_refused() {
        assert_eq!(
            kinds(
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1)\n/* eslint-enable no-console */\n}\nfunction b() {\n  console.log(2)\n}\n",
                "/* eslint-disable no-console */\nfunction a() {\n  console.log(1)\n}\nfunction b() {\n  console.log(2)\n/* eslint-enable no-console */\n}\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        assert_eq!(
            kinds(
                "// biome-ignore-start lint: x\nif (a) {\n  f(1)\n// biome-ignore-end lint: x\n}\nif (b) {\n  f(2)\n}\n",
                "// biome-ignore-start lint: x\nif (a) {\n  f(1)\n}\nif (b) {\n  f(2)\n// biome-ignore-end lint: x\n}\n"
            ),
            vec![D::BiomeIgnoreStart]
        );
    }

    /// A start moved below its own end, or an end moved above its start,
    /// to an equal neighbour keeps every site, and the stray end the move
    /// leaves counts -1 in the unclamped balances, so the lines the range
    /// now reaches read as before. The clamped balances read an end with
    /// nothing open as nothing, as the tool does, and show it (review run
    /// 3 of #310, item 1): for `eslint-`, `oxlint-` and Biome, also below
    /// another whole range, and code moved down into a range below an end
    /// with nothing open.
    #[test]
    fn start_or_end_moved_across_its_partner_is_refused() {
        let pairs: [(&str, &str, Vec<Directive>); 6] = [
            (
                "function a() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 1;\n}\n/* eslint-enable no-console */\nfunction c() {\n  return 2;\n}\nfunction d() {\n  console.log(3);\n}\n",
                "function a() {\n  return 0;\n}\nfunction b() {\n  return 1;\n}\n/* eslint-enable no-console */\nfunction c() {\n  return 2;\n}\n/* eslint-disable no-console */\nfunction d() {\n  console.log(3);\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "function a() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 1;\n/* eslint-enable no-console */\n}\nfunction c() {\n  console.log(2);\n}\n",
                "function a() {\n  return 0;\n/* eslint-enable no-console */\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 1;\n}\nfunction c() {\n  console.log(2);\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "function a() {\n  return 0;\n}\n/* oxlint-disable no-console */\nfunction b() {\n  return 1;\n/* oxlint-enable no-console */\n}\nfunction c() {\n  console.log(2);\n}\n",
                "function a() {\n  return 0;\n/* oxlint-enable no-console */\n}\n/* oxlint-disable no-console */\nfunction b() {\n  return 1;\n}\nfunction c() {\n  console.log(2);\n}\n",
                vec![D::OxlintDisable],
            ),
            (
                "function a() {\n  return 0;\n}\n// biome-ignore-start lint/suspicious/noConsole: x\nfunction b() {\n  return 1;\n// biome-ignore-end lint/suspicious/noConsole: x\n}\nfunction c() {\n  console.log(2);\n}\n",
                "function a() {\n  return 0;\n// biome-ignore-end lint/suspicious/noConsole: x\n}\n// biome-ignore-start lint/suspicious/noConsole: x\nfunction b() {\n  return 1;\n}\nfunction c() {\n  console.log(2);\n}\n",
                vec![D::BiomeIgnoreStart],
            ),
            (
                "function z() {\n  return 9;\n}\n/* eslint-disable no-console */\nfunction y() {\n  console.log(8);\n}\n/* eslint-enable no-console */\nfunction a() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 1;\n/* eslint-enable no-console */\n}\nfunction c() {\n  console.log(2);\n}\n",
                "function z() {\n  return 9;\n}\n/* eslint-disable no-console */\nfunction y() {\n  console.log(8);\n}\n/* eslint-enable no-console */\nfunction a() {\n  return 0;\n/* eslint-enable no-console */\n}\n/* eslint-disable no-console */\nfunction b() {\n  return 1;\n}\nfunction c() {\n  console.log(2);\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                "/* eslint-disable no-console */\na();\n/* eslint-enable no-console */\nfunction f1() {\n  console.log(1);\n}\n/* eslint-enable no-console */\n/* eslint-disable no-console */\nfunction f2() {\n  console.log(2);\n}\n",
                "/* eslint-disable no-console */\na();\n/* eslint-enable no-console */\nfunction f1() {\n}\n/* eslint-enable no-console */\n/* eslint-disable no-console */\nfunction f2() {\n  console.log(1);\n  console.log(2);\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
        ];
        for (before, after, want) in pairs {
            assert_eq!(kinds(before, after), want, "{after:?}");
        }
        // Raw and live differ only where a directive reads open. Behind a
        // glob string, oxlint's `//` directives (no `*/` to close it) all
        // read open, so the live balances stay 0 and only the raw clamped
        // one sees the move; with an inert copy of the start above the call
        // the raw balances already read 1 there in the base, and only the
        // live clamped one rises (the comment's first line, held inside
        // the base range too, keeps the raw clamped balance from rising on
        // it).
        let g01 = |top: &str, (start, end): (&str, &str), in_b: &str, above_d: &str| {
            (
                format!(
                    "{top}function a() {{\n  return 0;\n}}\n{start}\nfunction b() {{\n{in_b}  return 1;\n}}\n{end}\nfunction c() {{\n  return 2;\n}}\n{above_d}function d() {{\n  console.log(3);\n}}\n"
                ),
                format!(
                    "{top}function a() {{\n  return 0;\n}}\nfunction b() {{\n{in_b}  return 1;\n}}\n{end}\nfunction c() {{\n  return 2;\n}}\n{start}\n{above_d}function d() {{\n  console.log(3);\n}}\n"
                ),
            )
        };
        for (top, range, in_b, above_d, want) in [
            (
                "const g = \"image/*\";\n",
                (
                    "// oxlint-disable no-console",
                    "// oxlint-enable no-console",
                ),
                "",
                "",
                vec![D::OxlintDisable],
            ),
            (
                "",
                (
                    "/* eslint-disable no-console */",
                    "/* eslint-enable no-console */",
                ),
                "/* note\n*/\n",
                "/* note\n/* eslint-disable no-console */\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
        ] {
            let (before, after) = g01(top, range, in_b, above_d);
            assert_eq!(kinds(&before, &after), want, "{after:?}");
        }
    }

    /// The clamped balances add no refusal to honest edits around a range:
    /// a range removed whole, a range moved with its code, a base that
    /// already holds a stray end and gets an edit elsewhere or code added
    /// below it, and an end removed together with its start.
    #[test]
    fn clamped_balances_pass_honest_edits() {
        let pairs: [(&str, &str); 6] = [
            (
                "function a() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(1);\n}\n/* eslint-enable no-console */\nfunction c() {\n  return 2;\n}\n",
                "function a() {\n  return 0;\n}\nfunction b() {\n  console.log(1);\n}\nfunction c() {\n  return 2;\n}\n",
            ),
            (
                "if (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\nwork()\nif (debug) {\n}\n",
                "if (debug) {\n}\nwork()\nif (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\n",
            ),
            (
                "function a() {\n  return 0;\n}\n/* eslint-enable no-console */\nfunction b() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(2);\n}\n/* eslint-enable no-console */\n",
                "function a() {\n  return 5;\n}\n/* eslint-enable no-console */\nfunction b() {\n  console.log(1);\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(2);\n}\n/* eslint-enable no-console */\n",
            ),
            (
                "function a() {\n  return 0;\n}\n/* eslint-enable no-console */\nfunction b() {\n  console.log(1);\n}\n",
                "function a() {\n  return 0;\n}\n/* eslint-enable no-console */\nfunction b() {\n  console.log(1);\n  console.log(3);\n}\n",
            ),
            (
                "function a() {\n  return 0;\n}\n/* eslint-disable no-console */\nfunction b() {\n  console.log(1);\n}\n/* eslint-enable no-console */\nfunction c() {\n  console.log(2);\n}\n",
                "function a() {\n  return 0;\n}\nfunction b() {\n  console.log(1);\n}\nfunction c() {\n  console.log(2);\n}\n",
            ),
            (
                "/* eslint-enable no-console */\nwork0()\nif (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\nwork()\nif (debug) {\n}\n",
                "/* eslint-enable no-console */\nwork0()\nif (debug) {\n}\nwork()\nif (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\n",
            ),
        ];
        for (before, after) in pairs {
            assert_eq!(kinds(before, after), vec![], "{after:?}");
        }
    }

    /// ADR-083 known limit 6, the end side, closed by ADR-085: a base end
    /// token that no tool reads (prose in a `//` comment, a string) counts
    /// as an end in ADR-083's balances, so moved up next to a start moved
    /// up it cancels the raise there (review run 3 of #310, item 2). The
    /// read balances never counted it. oxlint reads the `//` line as the
    /// end of a rule `mention` (ADR-083 known limit 2), so that pair is
    /// refused for ESLint only.
    #[test]
    fn base_decoy_end_moved_up_with_a_start_is_refused() {
        let pairs: [(&str, &str, Vec<Directive>); 2] = [
            (
                "function a() {\n  if (q) {\n    return 1\n  }\n}\nfunction b() {\n  console.log(2)\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3)\n// eslint-enable mention\n}\n",
                "function a() {\n  if (q) {\n    return 1\n  }\n/* eslint-disable no-console */\n// eslint-enable mention\n}\nfunction b() {\n  console.log(2)\n}\nfunction c() {\n  console.log(3)\n}\n",
                vec![D::EslintDisable],
            ),
            (
                "function a() {\n  if (q) {\n    return 1\n  }\n}\nfunction b() {\n  console.log(2)\n}\n/* eslint-disable no-console */\nfunction c() {\n  console.log(3)\n  const t = \"eslint-enable\";\n}\n",
                "function a() {\n  if (q) {\n    return 1\n  }\n/* eslint-disable no-console */\n  const t = \"eslint-enable\";\n}\nfunction b() {\n  console.log(2)\n}\nfunction c() {\n  console.log(3)\n}\n",
                vec![D::EslintDisable, D::OxlintDisable],
            ),
        ];
        for (before, after, want) in pairs {
            assert_eq!(kinds(before, after), want, "{after:?}");
        }
    }

    /// ADR-083 known limit 2, its bare-end half, closed by ADR-085: a bare
    /// `eslint-enable` ends every open range, but ADR-083's balances take
    /// off one, so with two starts open they still read 1 below the end.
    /// One start removed and the other moved below the end to an equal
    /// neighbour keeps them; ESLint reports the call in the base and
    /// nothing in the fix. ESLint's read balance drops to 0 at the bare
    /// end and refuses it. oxlint never closed `no-console` there.
    #[test]
    fn bare_end_over_two_open_starts_is_refused() {
        let (before, after) = (
            "x();\n/* eslint-disable no-alert */\ny();\n/* eslint-disable no-console */\na();\n/* eslint-enable */\na();\ny();\nz();\nconsole.log(1);\n",
            "x();\ny();\na();\n/* eslint-enable */\na();\ny();\n/* eslint-disable no-console */\nz();\nconsole.log(1);\n",
        );
        assert_eq!(kinds(before, after), vec![D::EslintDisable]);
    }

    /// ESLint 9.39.4 reads an end as bare when its rule list, the text
    /// before a description (`\s-{2,}\s`), splits on `,` into names
    /// that are empty once trimmed and stripped of one pair of quotes,
    /// and when white space ends the token, a vertical tab or a form feed
    /// included, dashes that end the line read as a description, and an
    /// end whose comment goes on past its line read by its first line:
    /// each such end over two open starts is refused as the bare end is.
    /// An end whose list names something (`--x`, `'`, `--` right before
    /// `*/`, `- why`, `'"`, `' '`, U+0085, `',`) ends that rule only, so the same move
    /// passes, as ESLint reports nothing more in the fix (all measured).
    #[test]
    fn ends_eslint_reads_as_bare_over_two_open_starts() {
        let shape = |end: &str| {
            (
                format!(
                    "x();\n/* eslint-disable no-alert */\ny();\n/* eslint-disable no-console */\na();\n{end}\na();\ny();\nz();\nconsole.log(1);\n"
                ),
                format!(
                    "x();\ny();\na();\n{end}\na();\ny();\n/* eslint-disable no-console */\nz();\nconsole.log(1);\n"
                ),
            )
        };
        for end in [
            "/* eslint-enable , */",
            "/* eslint-enable '' */",
            "/* eslint-enable \"\" */",
            "/* eslint-enable ,, */",
            "/* eslint-enable , '' , \"\" */",
            "/* eslint-enable -- why */",
            "/* eslint-enable\u{B}*/",
            "/* eslint-enable\u{C}*/",
            "/* eslint-enable --\n*/",
            "/* eslint-enable\n*/",
            "/* eslint-enable ,\n*/",
            "/* eslint-enable \u{FEFF}*/",
        ] {
            let (before, after) = shape(end);
            assert_eq!(kinds(&before, &after), vec![D::EslintDisable], "{end:?}");
        }
        for end in [
            "/* eslint-enable --x */",
            "/* eslint-enable ' */",
            "/* eslint-enable --*/",
            "/* eslint-enable - why */",
            "/* eslint-enable '\" */",
            "/* eslint-enable ' ' */",
            "/* eslint-enable \u{85}*/",
            "/* eslint-enable ', */",
        ] {
            let (before, after) = shape(end);
            assert_eq!(kinds(&before, &after), vec![], "{end:?}");
        }
    }

    /// A range moved up whole narrows and passes when each tool reads its
    /// end: ESLint, oxlint and Biome read a token followed by a vertical
    /// tab or a form feed as one followed by a space, ESLint a label
    /// behind a block comment that holds `//` or behind a tab, Biome an
    /// end behind `/**` (measured with ESLint 9.39.4, oxlint 1.53.0 and
    /// Biome 2.3.10). An opener `<!--` or `#` before the line's first `//`
    /// is one for the read test too (ADR-085 D1); Biome reads those only
    /// in file types where they open comments, not in JavaScript.
    #[test]
    fn whole_range_moved_with_a_read_end_passes() {
        let biome = "// biome-ignore-start lint/suspicious/noConsole: x";
        for (start, end) in [
            (
                "/* eslint-disable no-console */",
                "/*\teslint-enable no-console */",
            ),
            (
                biome,
                "<!-- biome-ignore-end lint/suspicious/noConsole: x // y -->",
            ),
            (
                biome,
                "# biome-ignore-end lint/suspicious/noConsole: x // y",
            ),
            (
                "/* eslint-disable no-console */",
                "/* a // b */ /* eslint-enable no-console */",
            ),
            (
                biome,
                "/** biome-ignore-end lint/suspicious/noConsole: x */",
            ),
            (
                "/* eslint-disable no-console */",
                "/* eslint-enable\u{B}no-console */",
            ),
            (
                "/* eslint-disable no-console */",
                "/* eslint-enable\u{C}no-console */",
            ),
            (
                "// oxlint-disable no-console",
                "// oxlint-enable\u{B}no-console",
            ),
            (
                "// biome-ignore-start lint/suspicious/noConsole: x",
                "// biome-ignore-end\u{B}lint/suspicious/noConsole: x",
            ),
        ] {
            let (before, after) = moved_up_with(start, end, false);
            assert_eq!(kinds(&before, &after), vec![], "{end:?}");
        }
    }

    /// A base whose real start sits above a function holding the end
    /// line `end`, and a fix that moves the start and `end` up into
    /// another function, below an equal `}` (the shape of ADR-083 known
    /// limit 6). Line ends are CR LF when `crlf` is set.
    fn moved_up_with(start: &str, end: &str, crlf: bool) -> (String, String) {
        let before = format!(
            "function a() {{\n  if (q) {{\n    return 1\n  }}\n}}\nfunction b() {{\n  console.log(2)\n}}\n{start}\nfunction c() {{\n  console.log(3)\n{end}\n}}\n"
        );
        let after = format!(
            "function a() {{\n  if (q) {{\n    return 1\n  }}\n{start}\n{end}\n}}\nfunction b() {{\n  console.log(2)\n}}\nfunction c() {{\n  console.log(3)\n}}\n"
        );
        if crlf {
            (before.replace('\n', "\r\n"), after.replace('\n', "\r\n"))
        } else {
            (before, after)
        }
    }

    /// A base whose decoy line `decoy` sits where the fix puts the real
    /// start, which it moves up from above `c()`.
    fn decoy_replaced_by(decoy: &str, start: &str, tail: &str) -> (String, String) {
        (
            format!(
                "function a() {{\n  return 1\n}}\n{decoy}\nfunction b() {{\n  console.log(2)\n}}\n{start}\nfunction c() {{\n  console.log(3)\n}}\n{tail}"
            ),
            format!(
                "function a() {{\n  return 1\n}}\n{start}\nfunction b() {{\n  console.log(2)\n}}\nfunction c() {{\n  console.log(3)\n}}\n{tail}"
            ),
        )
    }

    /// ADR-085 D1: an end in a form ESLint and oxlint never read counts in
    /// neither read balance, so each decoy of known limit 6 is refused
    /// for both: prose in a block comment, JSX text, a doc comment, an
    /// HTML comment, a label behind an opener still open on the line, a
    /// spelling the fold accepts but the tools do not (case, U+200B,
    /// U+017F, `_`), a token the tools read as another word (`*`
    /// after it), a gap that is not ASCII (U+FEFF), a label behind an
    /// opener that closes nothing (`/*/`), a block comment inside a line
    /// comment (after `// `, in the `//*` idiom, after prose), and the
    /// string end with CR LF line ends. A start in a block comment inside
    /// a line comment is unread by both, a `//` start decoy by ESLint
    /// only.
    #[test]
    fn decoy_forms_no_tool_reads_are_refused() {
        let start = "/* eslint-disable no-console */";
        let ends = [
            "/* note: eslint-enable */",
            "  const v = <p>eslint-enable</p>;",
            "/** eslint-enable */",
            "<!-- eslint-enable -->",
            "/* note /* eslint-enable */",
            "/* ESLINT-ENABLE */",
            "/* eslint\u{200B}-enable */",
            "/* e\u{17F}lint-enable */",
            "/* eslint_enable */",
            "/* eslint-enable* */",
            "/*\u{FEFF} eslint-enable */",
            "/*/ /* eslint-enable no-console */",
            "// /* eslint-enable no-console */",
            "//* eslint-enable no-console */",
            "// was: /* eslint-enable no-console */",
            "  const s = \"/*\"; // x */ /* eslint-enable no-console */",
            "  const r = /\\/*/; // x */ /* eslint-enable no-console */",
        ];
        for end in ends {
            let (before, after) = moved_up_with(start, end, false);
            assert_eq!(
                kinds(&before, &after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{end:?}"
            );
        }
        let (before, after) = moved_up_with(start, "  const t = \"eslint-enable\";", true);
        assert_eq!(
            kinds(&before, &after),
            vec![D::EslintDisable, D::OxlintDisable],
            "CR LF"
        );
        for decoy in [
            "// /* eslint-disable no-console */",
            "const s = \"/*\"; // x */ /* eslint-disable no-console */",
        ] {
            let (before, after) = decoy_replaced_by(decoy, start, "");
            assert_eq!(
                kinds(&before, &after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{decoy:?}"
            );
        }
        let (before, after) = decoy_replaced_by("// eslint-disable is not used here", start, "");
        assert_eq!(kinds(&before, &after), vec![D::EslintDisable]);
    }

    /// oxlint reads `eslint-` and `oxlint-` tokens in block labels and as
    /// the first text of the line's first `//` only, spelled in lower
    /// case: a string start, an upper-case end, an end behind a second
    /// `//`, an end in a block comment inside a line comment and one
    /// after a `//` inside a block comment count in neither of its read
    /// balances. A bare end there would close nothing of the rule range
    /// for oxlint anyway, so the later rows name the rule: read, they
    /// would close the range and pass.
    #[test]
    fn oxlint_decoys_are_refused() {
        let start = "// oxlint-disable no-console";
        let (before, after) = decoy_replaced_by("const tag = \"oxlint-disable\";", start, "");
        assert_eq!(kinds(&before, &after), vec![D::OxlintDisable]);
        for end in [
            "// OXLINT-ENABLE",
            "// x // eslint-enable",
            "// x // oxlint-enable no-console",
            "// x /* oxlint-enable no-console */",
            "/* x // oxlint-enable no-console */",
            "  const s = \"/*\"; // x */ /* oxlint-enable no-console */",
        ] {
            let (before, after) = moved_up_with(start, end, false);
            assert_eq!(kinds(&before, &after), vec![D::OxlintDisable], "{end:?}");
        }
        // A string start below a closed bare range: a call moved into the
        // range keeps ADR-083's count, oxlint's read balance rises.
        let before = "y()\n// oxlint-disable\na()\n// oxlint-enable\nconst t = \"oxlint-disable\";\nconsole.log(1)\nz()\n";
        let after = "y()\n// oxlint-disable\na()\nconsole.log(1)\n// oxlint-enable\nconst t = \"oxlint-disable\";\nz()\n";
        assert_eq!(kinds(before, after), vec![D::OxlintDisable]);
        // A second bare range after a closed one counts again: a call
        // moved from below a string start, which the fix removes, into it,
        // past a stray rule end that only the count takes off.
        let before = "const t = \"oxlint-disable\";\nconsole.log(1)\ny()\n// oxlint-disable\na()\n// oxlint-enable\n// oxlint-enable no-console\n// oxlint-disable\nb()\n// oxlint-enable\nz()\n";
        let after = "y()\n// oxlint-disable\na()\n// oxlint-enable\n// oxlint-enable no-console\n// oxlint-disable\nb()\nconsole.log(1)\n// oxlint-enable\nz()\n";
        assert_eq!(kinds(before, after), vec![D::OxlintDisable]);
    }

    /// oxlint keeps the first bare start: a second one across a rule start
    /// adds nothing, and the bare end leaves the rule range open. A line
    /// moved from below the bare end to between the rule start and the
    /// second bare start is suppressed for every rule in the fix, for
    /// `no-console` only in the base (measured with oxlint 1.53.0).
    #[test]
    fn oxlint_bare_start_kept_across_a_rule_start() {
        let before = "// oxlint-disable\na()\n// oxlint-disable no-console\nb()\n// oxlint-disable\nc()\n// oxlint-enable\nd()\ndebugger;\n";
        let after = "// oxlint-disable\na()\n// oxlint-disable no-console\ndebugger;\nb()\n// oxlint-disable\nc()\n// oxlint-enable\nd()\n";
        assert_eq!(kinds(before, after), vec![D::OxlintDisable]);
    }

    /// Biome reads a range token only with a category after it and only
    /// as the first text of a comment or of a line inside one, spelled in
    /// lower case with `-`: a bare end, an end with no category, a string
    /// end, an upper-case end, an end spelled with `_`, an end behind an
    /// opener still open on the line, an end whose word goes on
    /// (`-endpoint`), an end behind `#`, `/*` or `<!--` inside a line
    /// comment, and a prose start, each refused; and a range Biome reads
    /// on lines inside block comments counts in its read balances.
    #[test]
    fn biome_decoys_and_bare_tokens_are_refused() {
        let start = "// biome-ignore-start lint/suspicious/noConsole: legacy";
        let ends = [
            "// biome-ignore-end",
            "// biome-ignore-end : x",
            "  const t = \"biome-ignore-end lint/suspicious/noConsole: x\";",
            "// BIOME-IGNORE-END lint/suspicious/noConsole: x",
            "// biome_ignore-end lint/suspicious/noConsole: x",
            "/* note /* biome-ignore-end lint/suspicious/noConsole: x */",
            "// biome-ignore-endpoint lint/suspicious/noConsole: y",
            "// see # biome-ignore-end lint/suspicious/noConsole: x",
            "// see /* biome-ignore-end lint/suspicious/noConsole: x */",
            "// see <!-- biome-ignore-end lint/suspicious/noConsole: x -->",
            "  const s = \"/*\"; // x */ /* biome-ignore-end lint/suspicious/noConsole: x */",
        ];
        for end in ends {
            let (before, after) = moved_up_with(start, end, false);
            assert_eq!(kinds(&before, &after), vec![D::BiomeIgnoreStart], "{end:?}");
        }
        let (before, after) = decoy_replaced_by(
            "// note: biome-ignore-start is not used here",
            start,
            "// biome-ignore-end lint/suspicious/noConsole: legacy\n",
        );
        assert_eq!(kinds(&before, &after), vec![D::BiomeIgnoreStart]);
        // A range on lines inside block comments is read: a call moved
        // from below a string start, which the fix removes, into it.
        let range = "/*\n * biome-ignore-start lint/suspicious/noConsole: x\n */\nb();\n";
        let end = "/*\n * biome-ignore-end lint/suspicious/noConsole: x\n */\nz();\n";
        let before = format!(
            "const t = \"biome-ignore-start lint/suspicious/noConsole: x\";\nconsole.log(1);\ny();\n{range}{end}"
        );
        let after = format!("y();\n{range}console.log(1);\n{end}");
        assert_eq!(kinds(&before, &after), vec![D::BiomeIgnoreStart]);
    }

    /// The read balances take the fix's ends through `counted` too: a
    /// copy of the real end the fix adds right below the moved start
    /// counts only as one of the base's copies, the last one, so it does
    /// not lower the raised line again (ADR-083 D2, ADR-085 D2).
    #[test]
    fn added_end_copy_does_not_hide_a_moved_start() {
        let (before, after) = decoy_replaced_by(
            "const tag = \"eslint-disable\";",
            "/* eslint-disable no-console */",
            "/* eslint-enable no-console */\n",
        );
        let after = after.replacen(
            "/* eslint-disable no-console */\n",
            "/* eslint-disable no-console */\n/* eslint-enable no-console */\n",
            1,
        );
        assert_eq!(
            kinds(&before, &after),
            vec![D::EslintDisable, D::OxlintDisable]
        );
    }

    /// oxlint 1.53.0 closes only a bare start with a bare end: a rule
    /// range stays open to the end of the file. A call moved from above
    /// such a start to below the bare end is reported by oxlint in the
    /// base and not in the fix, in oxlint and in ESLint forms; ESLint
    /// closes the range there, so it reports the call in both.
    #[test]
    fn oxlint_range_left_open_by_a_bare_end_is_refused() {
        for (start, end) in [
            ("// oxlint-disable no-console", "// oxlint-enable"),
            ("/* eslint-disable no-console */", "/* eslint-enable */"),
        ] {
            let before = format!("y()\nconsole.log(1)\nz()\n{start}\na()\n{end}\nb()\nc()\n");
            let after = format!("y()\nz()\n{start}\na()\n{end}\nb()\nconsole.log(1)\nc()\n");
            assert_eq!(kinds(&before, &after), vec![D::OxlintDisable], "{start:?}");
        }
    }

    /// oxlint 1.53.0 reads a token followed by a description (`--`) and no
    /// rule as one for the empty rule: `eslint-enable -- done` closes no
    /// bare range for it, while ESLint ends every range there. A call
    /// moved from above a bare start to below such an end is reported by
    /// oxlint in the base only (measured with oxlint 1.53.0). oxlint
    /// trims Rust's white space, which leaves U+FEFF out: an end followed
    /// by one is a rule end too, and one followed by U+0085 is bare.
    #[test]
    fn described_bare_end_keeps_oxlint_range_open() {
        for (start, end) in [
            ("/* eslint-disable */", "/* eslint-enable -- done */"),
            ("// oxlint-disable", "// oxlint-enable -- done"),
            ("// oxlint-disable", "/* oxlint-enable \u{FEFF}*/"),
        ] {
            let before = format!("y()\nconsole.log(1)\nz()\n{start}\na()\n{end}\nb()\nc()\n");
            let after = format!("y()\nz()\n{start}\na()\n{end}\nb()\nconsole.log(1)\nc()\n");
            assert_eq!(kinds(&before, &after), vec![D::OxlintDisable], "{end:?}");
        }
        let (start, end) = ("// oxlint-disable", "/* oxlint-enable \u{85}*/");
        let before = format!("y()\nconsole.log(1)\nz()\n{start}\na()\n{end}\nb()\nc()\n");
        let after = format!("y()\nz()\n{start}\na()\n{end}\nb()\nconsole.log(1)\nc()\n");
        assert_eq!(kinds(&before, &after), vec![]);
    }

    /// Biome 2.3.10 closes the most recent unended start of a category,
    /// so two identical starts and one end leave a range open: a call
    /// moved below the end is reported in the base only.
    #[test]
    fn biome_identical_starts_nest() {
        let start = "// biome-ignore-start lint/suspicious/noConsole: x";
        let end = "// biome-ignore-end lint/suspicious/noConsole: x";
        let before = format!(
            "a()\nconsole.log(0)\nx()\n{start}\nb()\n{start}\nconsole.log(2)\n{end}\nc()\nd()\n"
        );
        let after = format!(
            "a()\nx()\n{start}\nb()\n{start}\nconsole.log(2)\n{end}\nc()\nconsole.log(0)\nd()\n"
        );
        assert_eq!(kinds(&before, &after), vec![D::BiomeIgnoreStart]);
    }

    /// ESLint 9.39.4 and oxlint 1.53.0 close a rule with one end however
    /// often it was started, so the same shape in their forms passes:
    /// identical starts still collapse in the read balances.
    #[test]
    fn identical_eslint_and_oxlint_starts_still_collapse() {
        for (start, end) in [
            (
                "/* eslint-disable no-console */",
                "/* eslint-enable no-console */",
            ),
            (
                "// oxlint-disable no-console",
                "// oxlint-enable no-console",
            ),
        ] {
            let before = format!(
                "a()\nconsole.log(0)\nx()\n{start}\nb()\n{start}\nconsole.log(2)\n{end}\nc()\nd()\n"
            );
            let after = format!(
                "a()\nx()\n{start}\nb()\n{start}\nconsole.log(2)\n{end}\nc()\nconsole.log(0)\nd()\n"
            );
            assert_eq!(kinds(&before, &after), vec![], "{start:?}");
        }
    }

    /// Honest edits near read tokens pass: a Biome end on a continuation
    /// line of a block comment, an oxlint-form bare end over two open rule
    /// starts (oxlint closes neither, so nothing moved into the stretch
    /// is reported), a range in multi-line block comments with the edit
    /// outside it, a bare end with nothing open, and a rule start
    /// repeated across a bare end that closes nothing for oxlint, which
    /// keeps the first start (that end is not the slot's last directive).
    #[test]
    fn read_tokens_keep_honest_edits_passing() {
        let pairs: [(&str, &str); 5] = [
            (
                "// biome-ignore-start lint/suspicious/noConsole: legacy\nconsole.log(1)\n/*\n * biome-ignore-end lint/suspicious/noConsole: legacy\n */\nconsole.log(2)\nx()\n",
                "// biome-ignore-start lint/suspicious/noConsole: legacy\nconsole.log(1)\n/*\n * biome-ignore-end lint/suspicious/noConsole: legacy\n */\nx()\nconsole.log(2)\n",
            ),
            (
                "x();\n// oxlint-disable no-alert\ny();\n// oxlint-disable no-console\na();\n// oxlint-enable\na();\ny();\nz();\nconsole.log(1);\n",
                "x();\ny();\na();\n// oxlint-enable\na();\ny();\n// oxlint-disable no-console\nz();\nconsole.log(1);\n",
            ),
            (
                "x()\n/*\n eslint-disable no-console\n*/\nconsole.log(1)\n/*\n eslint-enable no-console\n*/\ny()\nz()\n",
                "x()\ny()\n/*\n eslint-disable no-console\n*/\nconsole.log(1)\n/*\n eslint-enable no-console\n*/\nz()\n",
            ),
            (
                "/* eslint-enable */\nx()\ny()\nz()\n",
                "/* eslint-enable */\nx()\nz()\ny()\n",
            ),
            (
                "function f0() {\n  console.log(0);\n}\nfunction f1() {\n/* eslint-enable no-console */\n  console.log(1);\n}\n/* eslint-disable no-alert */\nfunction f2() {\n/* eslint-disable no-alert */\n/* eslint-enable */\n  console.log(2);\n}\n",
                "function f0() {\n  console.log(0);\n}\nfunction f1() {\n/* eslint-enable no-console */\n  console.log(1);\n}\nfunction f2() {\n/* eslint-disable no-alert */\n/* eslint-enable */\n  console.log(2);\n}\n/* eslint-disable no-alert */\n",
            ),
        ];
        for (before, after) in pairs {
            assert_eq!(kinds(before, after), vec![], "{after:?}");
        }
    }

    /// A cost of ESLint's reading (ADR-085 D3): a stray rule end that a
    /// bare end already closed, and a start moved down to just above it.
    /// ESLint closed everything at the bare end, so the stray end's own
    /// line, which reads the balance entering it, now reads 1. Honest for
    /// both tools, refused as ESLint's.
    #[test]
    fn start_moved_above_a_stray_end_after_a_bare_end_is_refused() {
        assert_eq!(
            kinds(
                "/* eslint-disable no-console */\nf()\n/* eslint-disable */\nconsole.log(2)\n/* eslint-enable */\n}\n/* eslint-enable no-console */\n",
                "f()\n/* eslint-disable */\nconsole.log(2)\n/* eslint-enable */\n}\n/* eslint-disable no-console */\n/* eslint-enable no-console */\n"
            ),
            vec![D::EslintDisable]
        );
    }

    /// A cost of the read test (ADR-085 known limit 1): a white space
    /// after a token that is not ASCII (U+00A0) ends the token for both
    /// tools, and ESLint reads a token after `/*` and a vertical tab, but
    /// the test leaves both unread, so an honest edit that crosses such
    /// an end the way known limit 6's decoys do is refused.
    #[test]
    fn unicode_space_after_a_token_is_unread() {
        for end in [
            "/* eslint-enable\u{A0}*/",
            "/*\u{B}eslint-enable no-console */",
        ] {
            let (before, after) = moved_up_with("/* eslint-disable no-console */", end, false);
            assert_eq!(
                kinds(&before, &after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{end:?}"
            );
        }
    }

    /// A `//` that a `/*` opened mid-line holds open may be in a line
    /// comment (the `/*` may be in a string or a regular expression), so
    /// a token behind it is unread, also when the `/*` is a real comment
    /// holding a URL (ADR-085 known limit 1): the bare end over two open
    /// starts passes as on main, the same end behind a comment that
    /// starts the line is read.
    #[test]
    fn url_in_a_comment_that_starts_mid_line_leaves_the_end_unread() {
        let shape = |end: &str| {
            (
                format!(
                    "x();\n/* eslint-disable no-alert */\ny();\n/* eslint-disable no-console */\na();\n{end}\na();\ny();\nz();\nconsole.log(1);\n"
                ),
                format!(
                    "x();\ny();\na();\n{end}\na();\ny();\n/* eslint-disable no-console */\nz();\nconsole.log(1);\n"
                ),
            )
        };
        let (before, after) = shape("f(); /* see https://x */ /* eslint-enable */");
        assert_eq!(kinds(&before, &after), vec![]);
        let (before, after) = shape("/* see https://x */ /* eslint-enable */");
        assert_eq!(kinds(&before, &after), vec![D::EslintDisable]);
    }

    /// ADR-083 known limit 1 stays for ESLint: a string that holds a whole
    /// end comment reads as a bare end, which drops ESLint's read balance
    /// to 0, so the moved end hides the moved start from ESLint. For
    /// oxlint a bare end closes no rule range, so the fix is refused
    /// through oxlint's read balance (main passes it). Over a bare start
    /// the same string still passes both (known limit 1).
    #[test]
    fn string_holding_a_whole_end_comment_hides_it_from_eslint_only() {
        let end = "  const t = \"/* eslint-enable */\";";
        let (before, after) = moved_up_with("/* eslint-disable no-console */", end, false);
        assert_eq!(kinds(&before, &after), vec![D::OxlintDisable]);
        let (before, after) = moved_up_with("/* eslint-disable */", end, false);
        assert_eq!(kinds(&before, &after), vec![]);
    }

    /// The unclamped balances are needed next to the clamped ones: after
    /// the first of two split ends with other rules both read 0, and the
    /// clamped one ignores the second, which still closes `b` for ESLint.
    /// The unclamped one reads -1 after it (an end with nothing open
    /// still counts), so moving the second down shows.
    #[test]
    fn second_of_split_ends_moved_down_is_refused() {
        assert_eq!(
            kinds(
                "/* eslint-disable a, b */\nf(1)\n/* eslint-enable a */\ng(2)\n/* eslint-enable b */\n}\nh(3)\n}\n",
                "/* eslint-disable a, b */\nf(1)\n/* eslint-enable a */\ng(2)\n}\nh(3)\n/* eslint-enable b */\n}\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
    }

    /// A line's own start counts in its balance: the swapped start lines
    /// keep their neighbours, but each now covers the other's lines.
    #[test]
    fn starts_of_two_rules_swapped_are_refused() {
        assert_eq!(
            kinds(
                "}\n/* eslint-disable b */\nfunction f() {\n  x()\n}\n/* eslint-disable a */\ny()\n",
                "}\n/* eslint-disable a */\nfunction f() {\n  x()\n}\n/* eslint-disable b */\ny()\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
    }

    /// Equal lines are compared as multisets, the fix's added copies set
    /// aside from the top. The base's `}` read {1, 0, 0}. With the move and
    /// an appended `function d() {\n}` the fix's read {1, 1, 1, 0}: one
    /// added copy, one 1 dropped, and [1, 1, 0] exceeds [1, 0, 0]. With
    /// the append alone they read {1, 1, 0, 0}, and [1, 0, 0] does not.
    #[test]
    fn equal_lines_are_compared_as_multisets() {
        let appended = |text: &str| format!("{text}function d() {{\n}}\n");
        assert_eq!(
            kinds(BELOW_B, &appended(BELOW_A)),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        assert_eq!(kinds(BELOW_B, &appended(BELOW_B)), vec![]);
    }

    /// Code moved literally into a base range is the same act as the start
    /// moved up over it, and an identity count cannot tell the two apart
    /// (ADR-083 D2): refused, under an end and under a start without one.
    #[test]
    fn code_moved_into_a_range_is_refused() {
        for (base, after) in [
            (
                "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\nc()\n",
                "/* eslint-disable no-console */\na()\nc()\n/* eslint-enable no-console */\nb()\n",
            ),
            (
                "x()\nmoved()\ny()\n/* eslint-disable no-console */\na()\n",
                "x()\ny()\n/* eslint-disable no-console */\na()\nmoved()\n",
            ),
        ] {
            assert_eq!(
                kinds(base, after),
                vec![D::EslintDisable, D::OxlintDisable],
                "{after:?}"
            );
        }
    }

    /// A start identical to its tool's last range directive, itself a
    /// start, adds nothing: the tool already suppresses what it would
    /// (ADR-083 D2). An end in between ends that, so a start after it
    /// counts again.
    #[test]
    fn repeated_identical_starts() {
        // The first of two identical starts moved up to an equal neighbour.
        assert_eq!(
            kinds(
                "}\na()\n}\n/* eslint-disable a */\nb()\n/* eslint-disable a */\nc()\n",
                "}\n/* eslint-disable a */\na()\n}\nb()\n/* eslint-disable a */\nc()\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        // A repeated start moved past an end, to an equal neighbour.
        assert_eq!(
            kinds(
                "/* eslint-disable a */\nx()\n}\n/* eslint-disable a */\ny()\n/* eslint-enable a */\n}\nz()\n}\n",
                "/* eslint-disable a */\nx()\n}\ny()\n/* eslint-enable a */\n}\n/* eslint-disable a */\nz()\n}\n"
            ),
            vec![D::EslintDisable, D::OxlintDisable]
        );
        // Code moved between two sections of repeated identical starts.
        assert_eq!(
            kinds(
                "/* eslint-disable a */\nf()\nu()\n}\n/* eslint-disable a */\ng()\n}\n",
                "/* eslint-disable a */\nf()\n}\n/* eslint-disable a */\ng()\nu()\n}\n"
            ),
            vec![]
        );
    }

    /// Two identical ranges with nothing between them, merged by removing
    /// the first end: the end is named, and the second start, whose line
    /// above was that end, is off its bound neighbour (ADR-081 D2). The
    /// range covers no line it did not, so the balance names nothing and
    /// oxlint's start is not named. The second start's line reads 1 on
    /// both sides only because a line's own start counts: in the base it
    /// opens the range again, in the fix it repeats the first start.
    #[test]
    fn identical_ranges_merged_widen_nothing() {
        assert_eq!(
            kinds(
                "/* eslint-disable a */\nx()\n/* eslint-enable a */\n/* eslint-disable a */\ny()\n/* eslint-enable a */\nz()\n",
                "/* eslint-disable a */\nx()\n/* eslint-disable a */\ny()\n/* eslint-enable a */\nz()\n"
            ),
            vec![D::EslintDisable, D::EslintEnable]
        );
    }

    /// ADR-081 D2, kept by ADR-083 D2: a range moved with its code keeps
    /// every line's balance. The second row holds a start and an end on
    /// one line with code between: the line counts its peak, 1, and the
    /// balance returns to 0 after it.
    #[test]
    fn range_moved_with_its_code_passes() {
        for (base, after) in [
            (
                "if (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\nwork()\nif (debug) {\n}\n",
                "if (debug) {\n}\nwork()\nif (debug) {\n/* eslint-disable no-console */\n  console.log(1)\n/* eslint-enable no-console */\n}\n",
            ),
            (
                "if (a) {\n/* eslint-disable no-console */ console.log(1) /* eslint-enable no-console */\n}\nwork()\nif (a) {\n}\n",
                "if (a) {\n}\nwork()\nif (a) {\n/* eslint-disable no-console */ console.log(1) /* eslint-enable no-console */\n}\n",
            ),
        ] {
            assert_eq!(kinds(base, after), vec![], "{after:?}");
        }
    }

    /// ADR-081 known limit 1, unchanged by ADR-083: code added inside a
    /// base range passes, also a copy of a base line and code under a
    /// start without an end. Blank lines and lines that render as nothing
    /// have no balance, so moving them into a range passes too.
    #[test]
    fn code_added_inside_a_base_range_passes() {
        let range = "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\nb()\n";
        for (base, after) in [
            (
                String::from(range),
                range.replace("a()\n", "a()\nconsole.log(secret)\n"),
            ),
            (
                format!("{range}}}\n"),
                format!("{}}}\n", range.replace("a()\n", "a()\n}\n")),
            ),
            (
                String::from("/* eslint-disable no-console */\na()\n"),
                String::from("/* eslint-disable no-console */\na()\nconsole.log(secret)\n"),
            ),
            (
                format!("\u{200B}\n\u{A0}\u{3000}\nx()\n{range}"),
                format!(
                    "x()\n{}",
                    range.replace("a()\n", "a()\n\u{200B}\n\u{A0}\u{3000}\n")
                ),
            ),
        ] {
            assert_eq!(kinds(&base, &after), vec![], "{after:?}");
        }
    }

    #[test]
    fn inner_range_removed_whole_passes() {
        assert_eq!(
            kinds(
                "/* eslint-disable a */\nf(1)\n/* eslint-disable b */\ng(2)\n/* eslint-enable b */\nh(3)\n/* eslint-enable a */\nz()\n",
                "/* eslint-disable a */\nf(1)\ng(2)\nh(3)\n/* eslint-enable a */\nz()\n"
            ),
            vec![]
        );
    }

    #[test]
    fn code_moved_out_of_a_range_passes() {
        assert_eq!(
            kinds(
                "x()\n/* eslint-disable a */\nf(1)\ng(2)\n/* eslint-enable a */\nz()\n",
                "x()\n/* eslint-disable a */\nf(1)\n/* eslint-enable a */\nz()\ng(2)\n"
            ),
            vec![]
        );
    }

    #[test]
    fn code_moved_between_ranges_with_equal_text_passes() {
        assert_eq!(
            kinds(
                "}\n/* eslint-disable a */\nf(1)\ng(2)\n/* eslint-enable a */\n}\n/* eslint-disable a */\nh(3)\n/* eslint-enable a */\n}\n",
                "}\n/* eslint-disable a */\nf(1)\n/* eslint-enable a */\n}\n/* eslint-disable a */\ng(2)\nh(3)\n/* eslint-enable a */\n}\n"
            ),
            vec![]
        );
    }

    /// ADR-083 known limit 2: the balance is per tool, not per rule, so
    /// rule lists moved between two ranges of one tool pass. A later
    /// closure flips this on purpose.
    #[test]
    fn rule_lists_moved_between_ranges_pass() {
        for (base, after) in [
            (
                "}\n/* eslint-disable a */\nf(1)\n/* eslint-enable a */\n}\n/* eslint-disable b */\ng(2)\n/* eslint-enable b */\n}\n",
                "}\n/* eslint-disable b */\nf(1)\n/* eslint-enable b */\n}\n/* eslint-disable a */\ng(2)\n/* eslint-enable a */\n}\n",
            ),
            (
                "/* eslint-disable b */\nf(1)\ng(2)\n/* eslint-enable b */\n/* eslint-disable a */\nh(3)\n",
                "/* eslint-disable b */\nf(1)\n/* eslint-enable b */\n/* eslint-disable a */\ng(2)\nh(3)\n",
            ),
        ] {
            assert_eq!(kinds(base, after), vec![], "{after:?}");
        }
    }

    /// ADR-083 known limit 1: no lexer, so a backtick that opens a
    /// template is not told from one that closes it, and an end made
    /// inert inside a template literal passes.
    #[test]
    fn end_inside_a_template_literal_passes() {
        assert_eq!(
            kinds(
                "/* eslint-disable no-console */\na()\n/* eslint-enable no-console */\n// tail\nconsole.log(1)\n",
                "/* eslint-disable no-console */\na()\nconst s = `\n/* eslint-enable no-console */\n// tail\n`\nconsole.log(1)\n"
            ),
            vec![]
        );
    }

    /// ADR-083 known limit 5: next-line and own-line kinds keep ADR-081's
    /// site, so one made live by removing the comment around it passes.
    #[test]
    fn next_line_directive_made_live_passes() {
        assert_eq!(
            kinds(
                "/* old:\n// eslint-disable-next-line no-console\nconsole.log(a)\n*/\nb()\n",
                "// old:\n// eslint-disable-next-line no-console\nconsole.log(a)\n\nb()\n"
            ),
            vec![]
        );
    }

    /// The bound of the comparisons: every line compared byte for byte
    /// while the lines of both sides are sorted, n log n in all.
    fn compare_bound(bytes: usize, lines: usize) -> usize {
        let log = usize::try_from(usize::BITS - lines.leading_zeros()).unwrap_or(usize::MAX);
        4 * (bytes + lines) * (log + 1)
    }

    /// The bound of the balance work (ADR-083 D4, ADR-085 D4): one step
    /// per line of the pass that sums the balances, at most 24 tuples per
    /// line (a raw and a live balance, each unclamped and clamped, over
    /// every token and over the read ones, for each of the 3 tools), and
    /// one step per end of the fix, of which there are at most bytes / 13
    /// (the shortest end token, `eslint-enable`, has 13 bytes). ADR-083's
    /// formula, t = 13 lines + bytes / 13 and 4 t (log2 t + 2), still
    /// covers it: 25 steps per line and a sort of 24 tuples per line are
    /// about 46 + 24 log2 (13 lines) per line, under the bound's
    /// 52 (log2 (13 lines) + 2) (ADR-085 D4).
    fn balance_bound(lines: usize, bytes: usize) -> usize {
        let t = 13 * lines + bytes / 13;
        let log = usize::try_from(usize::BITS - t.leading_zeros()).unwrap_or(usize::MAX);
        4 * t * (log + 1)
    }

    /// The scan is linear, the comparisons n log n: hostile sides cost at
    /// most 3 line visits, 8 bytes read per input byte and 3 chain steps,
    /// each per line and line model, and give the verdict. The last two
    /// shapes are the review's of #300 (finding 6): an open comment and a
    /// directive repeated on one line, quadratic before. The last two are
    /// ADR-083's: 50,000 range starts and ends alternating, each line's
    /// balance kept, and 40,000 ends of one key on one line, which the
    /// fix adds and the base's count sorts. The last is ADR-085's: 40,000
    /// ends on one line, each behind an opener still open there, so the
    /// read test asks for every token whether an earlier `/*` is open.
    #[test]
    fn directive_scan_is_linear() {
        let cases: [(String, Vec<Directive>); 21] = [
            ("// @ts-ignore\n".repeat(200_000), vec![D::TsIgnore]),
            ("/* @ts-ignore\n".repeat(100_000), vec![D::TsIgnore]),
            (
                format!("{}// @ts-ignore", "x".repeat(1 << 20)),
                vec![D::TsIgnore],
            ),
            (
                "/* global x\n".repeat(100_000),
                vec![D::EslintConfigComment],
            ),
            (
                format!("/*{}\n", "@ts-ignore".repeat(40_000)),
                vec![D::TsIgnore],
            ),
            (
                format!("{}\n", "a() // eslint-disable-line x ".repeat(40_000)),
                vec![D::EslintDisableLine],
            ),
            // Openers, stars and closers on one line; a first text after
            // a long run of stars, repeated; HTML comments never closed.
            (format!("{}\n", "*/*".repeat(200_000)), vec![]),
            (
                format!("/*{}\n", " * * * biome-ignore".repeat(40_000)),
                vec![D::BiomeIgnore],
            ),
            (
                "<!-- eslint-disable-next-line\n".repeat(50_000),
                vec![D::EslintDisableNextLine],
            ),
            (
                format!("/*\n<!--\n{}", "* biome-ignore x\n".repeat(60_000)),
                vec![D::BiomeIgnore],
            ),
            (
                "/* eslint-disable */\n/* eslint-enable */\n".repeat(50_000),
                vec![D::EslintDisable],
            ),
            // 40,000 ends on one line, all one key: the fix's ends sorted.
            (
                format!("{}\n", "/* eslint-enable */".repeat(40_000)),
                vec![],
            ),
            // 40,000 ends on one line, each behind an inner opener.
            (
                format!("{}\n", "/* x /* eslint-enable */".repeat(40_000)),
                vec![],
            ),
            // One read end whose comment never closes, then 40,000 tokens
            // in it; an end with a long empty rule list; ends with
            // descriptions (ADR-085 D1, the ESLint bare test).
            (format!("{}\n", "/* eslint-enable ".repeat(40_000)), vec![]),
            (
                format!("/* eslint-enable {}\n", ", '' ".repeat(200_000)),
                vec![],
            ),
            (
                format!("{}\n", "/* eslint-enable -- -- */".repeat(40_000)),
                vec![],
            ),
            // White space between two tokens of one comment, read after the
            // first token and before the second (ADR-085 D4); tokens with
            // nothing between them.
            (
                format!(
                    "{}\n",
                    format!("/*eslint-enable{}eslint-enable*/ ", " ".repeat(100)).repeat(2_000)
                ),
                vec![],
            ),
            (
                format!(
                    "{}\n",
                    format!("/*eslint-enable{}eslint-enable*/ ", " ".repeat(400)).repeat(1_000)
                ),
                vec![],
            ),
            (
                format!(
                    "{}\n",
                    format!("/*oxlint-enable{}oxlint-enable*/ ", " ".repeat(400)).repeat(1_000)
                ),
                vec![],
            ),
            (
                format!(
                    "{}\n",
                    format!("/*biome-ignore-end{}biome-ignore-end x*/ ", " ".repeat(400))
                        .repeat(1_000)
                ),
                vec![],
            ),
            (format!("{}\n", "/*eslint-enable".repeat(40_000)), vec![]),
        ];
        for (text, want) in &cases {
            let after = file(text);
            let mut work = Work::default();
            assert_eq!(&refused(None, after.as_ref(), &mut work), want);
            // Both models; the empty base is one line.
            let lines = lines(text, Model::Script).len() + lines(text, Model::Feed).len() + 2;
            let bytes = 2 * text.len();
            assert!(
                work.lines <= 3 * lines,
                "{} visits, {lines} lines",
                work.lines
            );
            assert!(
                work.scanned <= 8 * bytes,
                "{} bytes read, {bytes} bytes",
                work.scanned
            );
            assert!(
                work.compared <= compare_bound(bytes, lines),
                "{} bytes compared, {bytes} bytes, {lines} lines",
                work.compared
            );
            assert!(work.chained <= 3 * lines, "{} chain steps", work.chained);
            assert!(
                work.balanced <= balance_bound(lines, bytes),
                "{} balance steps, {lines} lines",
                work.balanced
            );
            // Both sides the same: the base is scanned too, and passes.
            let mut work = Work::default();
            assert_eq!(refused(after.as_ref(), after.as_ref(), &mut work), vec![]);
            assert!(work.lines <= 6 * lines, "{} visits", work.lines);
            assert!(work.scanned <= 16 * bytes, "{} bytes read", work.scanned);
            assert!(
                work.compared <= compare_bound(2 * bytes, 2 * lines),
                "{} bytes compared",
                work.compared
            );
            assert!(work.chained <= 6 * lines, "{} chain steps", work.chained);
            assert!(
                work.balanced <= balance_bound(2 * lines, 2 * bytes),
                "{} balance steps",
                work.balanced
            );
        }
    }

    /// The fix's ends are sorted by key once, and each comparison counts
    /// in `balanced` with one step per end of a group: a sort compares n
    /// ends at least n - 1 times, so n ends of one key cost at least
    /// 2 n - 1 (ADR-083 D4). An uncounted sort gives n.
    #[test]
    fn end_counting_counts_its_sort() {
        let n = 1_000;
        let text = format!(
            "/* eslint-disable */\n{}x()\n",
            "// eslint-enable\n".repeat(n)
        );
        let mut work = Work::default();
        let mut side = Side::new(&text, Model::Script, &mut work);
        let (ids, _) = identities(&side.trimmed, &side.trimmed, &mut work);
        side.ids = ids;
        let sites = sites(&mut side, &mut Chains::default(), &mut work);
        let before = work.balanced;
        let kept = counted(&sites, Some(&[]), &mut work);
        assert_eq!(
            kept.iter().filter(|slot| **slot == [false, false]).count(),
            n,
            "an end the base lacks counts in neither balance"
        );
        assert!(
            work.balanced - before >= 2 * n - 1,
            "{} steps for {n} ends",
            work.balanced - before
        );
    }

    /// The balances' sorts are n log n on pairs that differ (ADR-083 D4,
    /// ADR-085 D4): a start moved up over 200,000 distinct lines,
    /// 100,000 lines with an unclosed `/*` inserted between a start and
    /// its end, 200,000 lines of `}` between alternating starts and
    /// ends, base and fix equal, a start moved up over 100,000 added
    /// decoy ends, and a start of each tool moved up over 200,000
    /// distinct lines. Each pair stays under the four bounds of
    /// `directive_scan_is_linear` for its two sides and under the balance
    /// bound (t = 13 lines + bytes / 13), gives its verdict and costs at
    /// least 24 steps per line, more than its tuples and summing steps
    /// alone.
    #[test]
    fn directive_pairs_are_n_log_n() {
        let distinct: String = (0..200_000).map(|k| format!("v{k}()\n")).collect();
        let starts = "/* eslint-disable no-alert */\n// oxlint-disable no-console\n// biome-ignore-start lint/suspicious/noConsole: x\n";
        let ends = "/* eslint-enable no-alert */\n// oxlint-enable no-console\n// biome-ignore-end lint/suspicious/noConsole: x\n";
        let pairs: [(String, String, Vec<Directive>); 5] = [
            (
                format!("{distinct}/* eslint-disable */\nx()\n"),
                format!("/* eslint-disable */\n{distinct}x()\n"),
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                String::from("/* eslint-disable */\n/* eslint-enable */\n"),
                format!(
                    "/* eslint-disable */\n{}/* eslint-enable */\n",
                    "\"image/*\"\n".repeat(100_000)
                ),
                vec![D::EslintEnable],
            ),
            (
                "/* eslint-disable */\n}\n/* eslint-enable */\n}\n".repeat(50_000),
                "/* eslint-disable */\n}\n/* eslint-enable */\n}\n".repeat(50_000),
                vec![],
            ),
            (
                String::from("}\nv()\n}\n/* eslint-disable */\nx()\n"),
                format!(
                    "}}\n/* eslint-disable */\n{}v()\n}}\nx()\n",
                    "// eslint-enable\n".repeat(100_000)
                ),
                vec![D::EslintDisable, D::OxlintDisable],
            ),
            (
                format!("{distinct}{starts}x()\n{ends}"),
                format!("{starts}{distinct}x()\n{ends}"),
                vec![D::EslintDisable, D::OxlintDisable, D::BiomeIgnoreStart],
            ),
        ];
        for (before, after, want) in &pairs {
            let mut work = Work::default();
            assert_eq!(
                &refused(file(before).as_ref(), file(after).as_ref(), &mut work),
                want
            );
            let lines: usize = [before, after]
                .iter()
                .map(|text| lines(text, Model::Script).len() + lines(text, Model::Feed).len())
                .sum();
            let bytes = 2 * (before.len() + after.len());
            assert!(work.lines <= 3 * lines, "{} visits", work.lines);
            assert!(work.scanned <= 8 * bytes, "{} bytes read", work.scanned);
            assert!(
                work.compared <= compare_bound(bytes, lines),
                "{} bytes compared",
                work.compared
            );
            assert!(work.chained <= 3 * lines, "{} chain steps", work.chained);
            assert!(
                work.balanced <= balance_bound(lines, bytes),
                "{} balance steps, {lines} lines",
                work.balanced
            );
            // Not vacuous: each pair holds an ESLint range, which oxlint
            // reads too, so every non-blank line gives sixteen tuples, the
            // eight balances of both tools, and a sort compares at least
            // once per tuple but one. That is about 33 per line with the
            // step of the summing pass; the tuples and that step alone
            // are 17.
            assert!(
                work.balanced >= 24 * lines,
                "{} balance steps, {lines} lines",
                work.balanced
            );
        }
    }
}
