//! Suppression directives of the patch policy (ADR-079, amending ADR-013).
//!
//! A fix must not buy a green lint or typecheck (ADR-075) by switching the
//! check off where it fails. The rule reads both sides of every changed
//! regular file, of any file type, and matches raw tokens after a fold,
//! with no lexer: a directive in a string literal counts, because the
//! tools honor directives in comments of file types no lexer here reads
//! (Vue, Svelte, CSS, GraphQL, HTML), and the measurement found none in a
//! string (ADR-079, D3).
//!
//! Every occurrence of a directive becomes a *site*: its own line plus the
//! lines that decide what it reaches ([`Reach`]). A suppressing site that
//! occurs more often after the fix than in the base is refused, and so is
//! an ending site (`@ts-check`, `eslint-enable`, ...) that occurs less
//! often while its opener's count did not drop. A directive the base
//! already has, kept with the code it covers, matches its base site and
//! passes, also when it was moved or re-indented; one whose covered line
//! the fix edits does not (ADR-079, D2).
//!
//! The scan is linear in the side's length: one forward and one backward
//! pass over the lines, counted by [`Work`], and the sites are sorted and
//! compared by merge.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::patch::{Entry, EntryKind};
use crate::patch_path::fold_char;
use crate::values::is_default_ignorable;

/// The number of [`Directive`]s.
pub const DIRECTIVES: usize = 17;

/// A comment that switches a lint or type check off, or whose removal does
/// (ADR-079, D1). Matched after the fold of [`Directive`]'s tokens.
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
    /// The whole file: the number of non-blank lines above.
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

/// The work of a scan, counted where it happens, so a test can pin that it
/// grows linearly without a clock (the method of `line_diff`, #128).
#[derive(Debug, Default)]
pub(crate) struct Work {
    /// Line visits: the split and each of the two passes add one per
    /// line.
    pub(crate) lines: usize,
    /// Positions of folded text the token scan tried.
    pub(crate) scanned: usize,
}

/// The lines of `text`, split at every JavaScript line terminator: CR LF,
/// LF, CR, U+2028 and U+2029, which TypeScript and ESLint end a `//`
/// comment at. Ends as a split does: `"a\n"` is `"a"` and `""`.
fn lines(text: &str) -> Vec<&str> {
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

/// Whitespace in the widest sense the tools use, plus the code points that
/// render as nothing: a line of only these is blank, and site lines are
/// compared without them at either end. Wider than JavaScript's `trim`, so
/// a line a tool reads as code is never skipped as blank here; the other
/// way round only refuses more (ADR-079, D2).
fn is_space(c: char) -> bool {
    c.is_whitespace() || is_default_ignorable(c)
}

fn trim(line: &str) -> &str {
    line.trim_matches(is_space)
}

/// The fold of one line: [`fold_char`] (default-ignorables dropped, the
/// ADR-013 D4 table, ASCII lowercase) and `_` read as `-`, as Biome reads
/// `biome_ignore`.
fn fold(line: &str, out: &mut String) {
    out.clear();
    for c in line.chars() {
        if c == '_' {
            out.push('-');
        } else {
            fold_char(c, out);
        }
    }
}

/// The token kinds in a folded line, left to right, the longest token at
/// each position.
fn tokens(folded: &str, work: &mut Work, found: &mut Vec<Directive>) {
    let bytes = folded.as_bytes();
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|r| !r.is_empty()) {
        work.scanned = work.scanned.saturating_add(1);
        let best = TOKENS
            .iter()
            .filter(|(token, _)| rest.starts_with(token.as_bytes()))
            .max_by_key(|(token, _)| token.len());
        match best {
            Some((token, directive)) => {
                found.push(*directive);
                at += token.len();
            }
            None => at += 1,
        }
    }
}

/// Whether an ESLint configuration comment's label starts `text`:
/// `eslint`, `global`, `globals` or `exported` followed by whitespace or
/// the end, or `eslint-` followed by a word that does not start a disable
/// or enable token, which covers the environment label (deprecated in
/// ESLint 9, still read by 8) without naming it.
fn label_at(text: &str) -> bool {
    let ends_label = |rest: &str| rest.chars().next().is_none_or(char::is_whitespace);
    let word = |label: &str| text.strip_prefix(label).is_some_and(ends_label);
    let dashed = text.strip_prefix("eslint-").is_some_and(|rest| {
        rest.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            && !rest.starts_with("disable")
            && !rest.starts_with("enable")
    });
    word("eslint") || dashed || word("global") || word("globals") || word("exported")
}

/// How many ESLint configuration comments a folded, trimmed line holds:
/// one per `/*` whose text (after further `*` and whitespace) starts with
/// a label, plus one when the line itself starts with a label and the
/// nearest non-blank line above is `/*` alone.
fn config_comments(folded: &str, after_lone_opener: bool) -> usize {
    let mut count = usize::from(after_lone_opener && label_at(folded));
    let mut rest = folded;
    while let Some(at) = rest.find("/*") {
        rest = rest.get(at + 2..).unwrap_or("");
        let text = rest.trim_start_matches(|c: char| c == '*' || c.is_whitespace());
        count += usize::from(label_at(text));
    }
    count
}

/// Whether a block comment opened on `line` is still open at its end: its
/// last `/*` has no `*/` after it.
fn comment_open_at_end(line: &str) -> bool {
    line.rfind("/*")
        .and_then(|at| line.get(at + 2..))
        .is_some_and(|rest| !rest.contains("*/"))
}

/// What a site holds besides the directive's own line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Anchor<'t> {
    /// Nothing ([`Reach::OwnLine`]).
    Own,
    /// The start of the file: a range start with no non-blank line above.
    Start,
    /// A line, trimmed.
    Line(&'t str),
    /// The end of the file: no covered line or non-blank line below.
    End,
    /// The number of non-blank lines above ([`Reach::File`]).
    Above(usize),
}

/// One occurrence of a directive: its kind, its own line (trimmed, not
/// folded), and for a next-line directive the line right after its
/// comment (the line ESLint and oxlint cover, even a `//` line), the
/// number of lines up to its covered line and that line (the line
/// TypeScript and Biome cover); for the other kinds `next` is
/// [`Anchor::Own`], `skipped` 0 and `anchor` what [`Reach`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site<'t> {
    directive: Directive,
    line: &'t str,
    next: Anchor<'t>,
    skipped: usize,
    anchor: Anchor<'t>,
}

/// Every site of one side, sorted, and the occurrence count of each kind.
struct Sites<'t> {
    sites: Vec<Site<'t>>,
    counts: [usize; DIRECTIVES],
}

/// The sites of a side's text: the split, one forward pass (trim, fold,
/// tokens, the non-blank line above) and one backward pass (the next code line, the
/// next line holding `*/`, the next non-blank line), then one site per
/// token.
fn sites<'t>(text: &'t str, work: &mut Work) -> Sites<'t> {
    let raw = lines(text);
    let n = raw.len();
    // The split visits every line once.
    work.lines = work.lines.saturating_add(n);
    // Forward: the trimmed line, the nearest non-blank line strictly
    // above, the number of non-blank lines above, and the tokens.
    let mut trimmed: Vec<&str> = Vec::with_capacity(n);
    let mut above = vec![None; n];
    let mut count_above = vec![0usize; n];
    let mut hits: Vec<(usize, Directive)> = Vec::new();
    let mut folded = String::new();
    let mut found = Vec::new();
    let mut last: Option<usize> = None;
    let mut seen = 0usize;
    let mut lone_opener = false;
    for (k, whole) in raw.iter().enumerate() {
        work.lines = work.lines.saturating_add(1);
        let line = trim(whole);
        trimmed.push(line);
        if let (Some(slot), Some(count)) = (above.get_mut(k), count_above.get_mut(k)) {
            *slot = last;
            *count = seen;
        }
        fold(line, &mut folded);
        let folded_line = trim(&folded);
        found.clear();
        tokens(folded_line, work, &mut found);
        for _ in 0..config_comments(folded_line, lone_opener) {
            found.push(Directive::EslintConfigComment);
        }
        hits.extend(found.iter().map(|d| (k, *d)));
        if !folded_line.is_empty() {
            lone_opener = folded_line == "/*";
        }
        if !line.is_empty() {
            last = Some(k);
            seen += 1;
        }
    }
    // Backward: the first line at or after each line that is code (not
    // blank, not a `//` line), that holds `*/`, and that is not blank.
    let mut next_code = vec![None; n + 1];
    let mut next_close = vec![None; n + 1];
    let mut next_filled = vec![None; n + 1];
    for k in (0..n).rev() {
        work.lines = work.lines.saturating_add(1);
        let line = trimmed.get(k).copied().unwrap_or("");
        let code = !line.is_empty() && !line.starts_with("//");
        let close = raw.get(k).is_some_and(|l| l.contains("*/"));
        let (c, x, f) = (
            next_code.get(k + 1).copied().flatten(),
            next_close.get(k + 1).copied().flatten(),
            next_filled.get(k + 1).copied().flatten(),
        );
        if let Some(slot) = next_code.get_mut(k) {
            *slot = if code { Some(k) } else { c };
        }
        if let Some(slot) = next_close.get_mut(k) {
            *slot = if close { Some(k) } else { x };
        }
        if let Some(slot) = next_filled.get_mut(k) {
            *slot = if line.is_empty() { f } else { Some(k) };
        }
    }
    let at = |k: Option<usize>| -> Anchor<'t> {
        k.and_then(|k| trimmed.get(k).copied())
            .map_or(Anchor::End, Anchor::Line)
    };
    let mut counts = [0usize; DIRECTIVES];
    let mut out = Vec::with_capacity(hits.len());
    for (k, directive) in hits {
        if let Some(count) = counts.get_mut(directive.index()) {
            *count += 1;
        }
        let line = trimmed.get(k).copied().unwrap_or("");
        let (next, skipped, anchor) = match directive.reach() {
            Reach::NextLine => {
                // A block comment still open at the end of the token's
                // line ends on the line holding `*/`; the search starts
                // after it.
                let from = if raw.get(k).is_some_and(|l| comment_open_at_end(l)) {
                    next_close
                        .get(k + 1)
                        .copied()
                        .flatten()
                        .map_or(n, |close| close + 1)
                } else {
                    k + 1
                };
                match next_code.get(from).copied().flatten() {
                    Some(covered) => (at(Some(from)), covered - k - 1, at(Some(covered))),
                    None => (Anchor::End, 0, Anchor::End),
                }
            }
            Reach::OwnLine => (Anchor::Own, 0, Anchor::Own),
            Reach::RangeStart => (
                Anchor::Own,
                0,
                above
                    .get(k)
                    .copied()
                    .flatten()
                    .map_or(Anchor::Start, |p| at(Some(p))),
            ),
            Reach::RangeEnd => (
                Anchor::Own,
                0,
                at(next_filled.get(k + 1).copied().flatten()),
            ),
            Reach::File => (
                Anchor::Own,
                0,
                Anchor::Above(count_above.get(k).copied().unwrap_or(0)),
            ),
        };
        out.push(Site {
            directive,
            line,
            next,
            skipped,
            anchor,
        });
    }
    out.sort_unstable();
    Sites { sites: out, counts }
}

/// The content of a regular file, read lossily: a side that is not text is
/// still scanned (an after side like that is also `NotText`).
fn regular(entry: Option<&Entry>) -> Option<String> {
    entry
        .filter(|e| matches!(e.kind, EntryKind::File | EntryKind::Executable))
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
}

/// The directives a change adds or ends, in [`Directive::ALL`] order, each
/// once (ADR-079, D2). Nothing when the after side is absent or not a
/// regular file; a base side that is not a regular file has no sites.
pub(crate) fn refused(
    before: Option<&Entry>,
    after: Option<&Entry>,
    work: &mut Work,
) -> Vec<Directive> {
    let Some(now_text) = regular(after) else {
        return Vec::new();
    };
    let was_text = regular(before).unwrap_or_default();
    let was = sites(&was_text, work);
    let now = sites(&now_text, work);
    let mut refuse = [false; DIRECTIVES];
    let mut ended = [false; DIRECTIVES];
    // Merge the two sorted lists, one distinct site at a time.
    let (mut i, mut j) = (0, 0);
    loop {
        let site = match (was.sites.get(i), now.sites.get(j)) {
            (Some(a), Some(b)) => *a.min(b),
            (Some(a), None) => *a,
            (None, Some(b)) => *b,
            (None, None) => break,
        };
        let mut before_count = 0usize;
        while was.sites.get(i) == Some(&site) {
            before_count += 1;
            i += 1;
        }
        let mut after_count = 0usize;
        while now.sites.get(j) == Some(&site) {
            after_count += 1;
            j += 1;
        }
        let d = site.directive.index();
        match site.directive.direction() {
            Direction::Suppressing if after_count > before_count => {
                if let Some(flag) = refuse.get_mut(d) {
                    *flag = true;
                }
            }
            Direction::Ending if after_count < before_count => {
                if let Some(flag) = ended.get_mut(d) {
                    *flag = true;
                }
            }
            Direction::Either if after_count != before_count => {
                if let Some(flag) = refuse.get_mut(d) {
                    *flag = true;
                }
            }
            _ => {}
        }
    }
    let count = |sites: &Sites<'_>, d: Directive| sites.counts.get(d.index()).copied().unwrap_or(0);
    Directive::ALL
        .into_iter()
        .filter(|d| {
            let k = d.index();
            refuse.get(k).copied().unwrap_or(false)
                || (ended.get(k).copied().unwrap_or(false)
                    && d.opener()
                        .is_none_or(|opener| count(&now, opener) >= count(&was, opener)))
        })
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

    fn kinds(before: &str, after: &str) -> Vec<Directive> {
        kinds_at("src/a.ts", Some(before), Some(after))
    }

    fn added(after: &str) -> Vec<Directive> {
        kinds_at("src/a.ts", None, Some(after))
    }

    use Directive as D;

    /// One row per directive: a base and an after side whose only
    /// difference is that directive added (or, for the ending kinds,
    /// removed). The verdict is exactly one `SuppressesChecks` naming it
    /// at the change's index (AC 2).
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
            assert_eq!(
                judge(vec![change("src/a.ts", file(before), file(after))]),
                PatchVerdict::Reject(vec![suppresses(0, *directive)]),
                "{directive:?}"
            );
        }
    }

    #[test]
    fn ending_directives_refused_when_removed() {
        let range = |end: &str| {
            format!("/* {end}-disable rule */\na()\n/* {end}-enable rule */\nb()\nc()\n")
        };
        for (end, directive) in [("eslint", D::EslintEnable), ("oxlint", D::OxlintEnable)] {
            let base = range(end);
            // Removed.
            let removed = base.replace(&format!("/* {end}-enable rule */\n"), "");
            assert_eq!(kinds(&base, &removed), vec![directive], "{end} removed");
            // Moved down, so the range reaches `b()`.
            let moved =
                format!("/* {end}-disable rule */\na()\nb()\n/* {end}-enable rule */\nc()\n");
            assert_eq!(kinds(&base, &moved), vec![directive], "{end} moved");
        }
        let biome = "// biome-ignore-start lint: x\na()\n// biome-ignore-end lint: x\nb()\nc()\n";
        assert_eq!(
            kinds(biome, "// biome-ignore-start lint: x\na()\nb()\nc()\n"),
            vec![D::BiomeIgnoreEnd]
        );
        assert_eq!(
            kinds(
                biome,
                "// biome-ignore-start lint: x\na()\nb()\n// biome-ignore-end lint: x\nc()\n"
            ),
            vec![D::BiomeIgnoreEnd]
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
        // So does a line skipped in between, which the site counts.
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
        assert_eq!(kinds(base, after), vec![D::EslintDisable]);
        let biome = "a()\nb()\n// biome-ignore-start lint: x\nc()\n";
        let up = "a()\n// biome-ignore-start lint: x\nb()\nc()\n";
        assert_eq!(kinds(biome, up), vec![D::BiomeIgnoreStart]);
    }

    #[test]
    fn range_end_moved_down_is_refused() {
        let base = "/* eslint-disable no-console */\nconsole.log(a)\n/* eslint-enable no-console */\nconsole.log(b)\nconsole.log(c)\n";
        let after = "/* eslint-disable no-console */\nconsole.log(a)\nconsole.log(b)\n/* eslint-enable no-console */\nconsole.log(c)\n";
        assert_eq!(kinds(base, after), vec![D::EslintEnable]);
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

    #[test]
    fn cr_only_lines_split() {
        // An edit above the directive passes only if CR splits the lines.
        let base = "foo()\r// @ts-ignore\rbar()\r";
        let after = "foo(1)\r// @ts-ignore\rbar()\r";
        assert_eq!(kinds(base, after), vec![]);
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
        let base = "/* @ts-ignore\n  reason\n  more */\nfoo()\nbar()\n";
        assert_eq!(
            kinds(base, "/* @ts-ignore\n  reason\n  more */\nfoo(1)\nbar()\n"),
            vec![D::TsIgnore]
        );
        assert_eq!(
            kinds(base, "/* @ts-ignore\n  reason\n  more */\nfoo()\nbar(1)\n"),
            vec![]
        );
        // Never closed: the covered line is the end.
        assert_eq!(
            kinds("/* @ts-ignore\na()\n", "/* @ts-ignore\na(1)\n"),
            vec![]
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
            "/** eslint no-console: off */\na()\n",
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

    /// The scan is linear: hostile sides cost at most 4 line visits per
    /// line and one scan position per folded byte (at most 3 per input
    /// byte, a lossy U+FFFD being 3 bytes), and give the verdict.
    #[test]
    fn directive_scan_is_linear() {
        let cases: [(String, Vec<Directive>); 4] = [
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
        ];
        for (text, want) in &cases {
            let after = file(text);
            let mut work = Work::default();
            assert_eq!(&refused(None, after.as_ref(), &mut work), want);
            // The empty base is one line.
            let lines = lines(text).len() + 1;
            assert!(
                work.lines <= 4 * lines,
                "{} visits, {lines} lines",
                work.lines
            );
            assert!(
                work.scanned <= 3 * text.len(),
                "{} positions, {} bytes",
                work.scanned,
                text.len()
            );
            // Both sides the same: the base is scanned too, and passes.
            let mut work = Work::default();
            assert_eq!(refused(after.as_ref(), after.as_ref(), &mut work), vec![]);
            assert!(work.lines <= 4 * 2 * lines, "{} visits", work.lines);
        }
    }
}
