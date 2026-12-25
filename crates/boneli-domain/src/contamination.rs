//! The contamination probe's rule (ADR-100, D8; ADR-115, D2): which paths
//! a model guessed from a case's ticket alone, judged against the case's
//! localization truth.
//!
//! [`judge_guess`] takes the guessed paths as the model gave them, the
//! truth spans of the hidden part and the case's upstream name, and gives
//! a hit, a miss, or a [`GuessRefusal`]: an answer that is no list of
//! paths a checkout could open, which is a failed probe and never a miss.
//! A miss and a refusal both let a case count in a measured round, so a
//! path written in a common form (quoted, with a line reference, `./`, a
//! diff side or header, a forge URL, the repository in front) is read as
//! the path it names, a path that holds a truth path with no ASCII path
//! character next to it, one written prefix aside (ADR-129), is a hit
//! too, and both are judged before any refusal but the cap on the paths a
//! guess may name; an entry whose first path is a held truth path is a
//! hit before that cap too (ADR-126). A hit can only exclude a case.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::case::TruthSpan;
use crate::gate::{CitationProblem, path_problem};
use crate::values::is_default_ignorable;

/// The most paths one guess may name (ADR-115, D2). A hit needs only one
/// guessed path equal to a truth path, so every guess past what a model
/// that remembers the fix needs adds chance hits only; fixes change a
/// median of 2 files and a p90 of 12 (ADR-013, 769 merged fixes), and the
/// truth holds the root cause's spans, which can be fewer files than the
/// fix touches, so 1 could miss a model that names a fix file first.
pub const MAX_GUESSED_PATHS: usize = 5;

/// The longest guessed path, in bytes: Linux `PATH_MAX` (4,096) less its
/// NUL, as `patch::MAX_TARGET`; no path of a checkout opens through a
/// longer one.
pub const MAX_GUESSED_PATH_BYTES: usize = 4_095;

/// Why one guessed path is no path a checkout could hold as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuessPathProblem {
    /// It fails the citation path rule ([`path_problem`]): blank,
    /// absolute, a backslash, a NUL, an empty, `.` or `..` component. A
    /// leading `https://` or `http://`, or else one leading `./` or `/`,
    /// is left out of this check ([`rule_form`]): a forge URL and a path
    /// written from the root are judged by their form.
    Rule(CitationProblem),
    /// Longer than [`MAX_GUESSED_PATH_BYTES`] bytes.
    TooLong,
    /// Its first or last character is white space or a Unicode
    /// `Default_Ignorable_Code_Point`: a path a model padded, which byte
    /// equality would read as a miss.
    EdgeBlank,
    /// It holds a control character (`char::is_control`): a line end or an
    /// escape inside a path is an answer that is no path.
    Control,
}

/// Why a guess is a failed probe rather than a hit or a miss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuessRefusal {
    /// The guess names no path.
    NoPaths,
    /// The guess names more than [`MAX_GUESSED_PATHS`] paths: more
    /// entries, or, when no entry names a truth path or opens with one
    /// it holds, more paths in all counted by [`judge_guess`]'s runs.
    TooMany {
        /// How many it names.
        count: usize,
    },
    /// A guessed path is no path.
    Path {
        /// Its index in the guess, from 0.
        index: usize,
        /// The rule it fails.
        problem: GuessPathProblem,
    },
}

/// The problem of one guessed path, in this order: [`path_problem`] of
/// its [`rule_form`], then the length, then a blank first or last
/// character, then a control character anywhere.
fn guess_path_problem(path: &str) -> Option<GuessPathProblem> {
    if let Some(problem) = path_problem(rule_form(path)) {
        return Some(GuessPathProblem::Rule(problem));
    }
    if path.len() > MAX_GUESSED_PATH_BYTES {
        return Some(GuessPathProblem::TooLong);
    }
    let blank = |c: char| c.is_whitespace() || is_default_ignorable(c);
    if path.chars().next().is_some_and(blank) || path.chars().next_back().is_some_and(blank) {
        return Some(GuessPathProblem::EdgeBlank);
    }
    if path.chars().any(char::is_control) {
        return Some(GuessPathProblem::Control);
    }
    None
}

/// `path` without a leading `https://` or `http://`.
fn without_scheme(path: &str) -> &str {
    path.strip_prefix("https://")
        .or_else(|| path.strip_prefix("http://"))
        .unwrap_or(path)
}

/// What the citation path rule judges of a guessed path, here and in
/// [`Probe::new`]: the path without a leading `https://` or `http://`,
/// or else without one leading `./` or `/` (written form 4).
///
/// [`Probe::new`]: crate::Probe::new
pub(crate) fn rule_form(path: &str) -> &str {
    let rest = without_scheme(path);
    if rest.len() < path.len() {
        return rest;
    }
    rest.strip_prefix("./")
        .or_else(|| rest.strip_prefix('/'))
        .unwrap_or(rest)
}

/// `text` without a trailing run of one or more ASCII digits, or `None`
/// when it does not end in one.
fn without_digits(text: &str) -> Option<&str> {
    let kept = text.trim_end_matches(|c: char| c.is_ascii_digit());
    (kept.len() < text.len()).then_some(kept)
}

/// `text` without a trailing `<n><dash><n>`, `<n>` a run of ASCII digits.
fn without_range<'a>(text: &'a str, dash: &str) -> Option<&'a str> {
    without_digits(text)
        .and_then(|rest| rest.strip_suffix(dash))
        .and_then(without_digits)
}

/// `text` without its wrapping (ADR-115, D2, written forms 1 and 2), as
/// often as it has one: a trailing `.`, `,`, `;` or `:` (a path that ends
/// a sentence or a list item), and one pair of equal backticks, quotes or
/// apostrophes around it. Each step drops at least one byte, so it ends.
fn unwrapped(mut text: &str) -> &str {
    loop {
        if let Some(rest) = text.strip_suffix(['.', ',', ';', ':']) {
            text = rest;
            continue;
        }
        let quoted = ['`', '"', '\'']
            .into_iter()
            .find_map(|q| text.strip_prefix(q).and_then(|rest| rest.strip_suffix(q)));
        match quoted {
            Some(rest) => text = rest,
            None => return text,
        }
    }
}

/// Every form of `text` without one line reference at its end (ADR-115,
/// D2, written form 3): `:<n>`, `:<n>:<n>`, `:<n>-<n>`, `#L<n>`,
/// `#L<n>-L<n>`, `#L<n>-<n>`, ` (line <n>)` and ` (lines <n>-<n>)`, `<n>`
/// one or more ASCII digits. A text may have more than one such form
/// (`a:1:2` is `a:1` with `:2` and `a` with `:1:2`); all are given.
fn without_line_reference(text: &str) -> [Option<&str>; 8] {
    let closed = text.strip_suffix(')');
    [
        without_digits(text).and_then(|rest| rest.strip_suffix(':')),
        without_digits(text)
            .and_then(|rest| rest.strip_suffix(':'))
            .and_then(without_digits)
            .and_then(|rest| rest.strip_suffix(':')),
        without_range(text, "-").and_then(|rest| rest.strip_suffix(':')),
        without_digits(text).and_then(|rest| rest.strip_suffix("#L")),
        without_range(text, "-L").and_then(|rest| rest.strip_suffix("#L")),
        without_range(text, "-").and_then(|rest| rest.strip_suffix("#L")),
        closed
            .and_then(without_digits)
            .and_then(|rest| rest.strip_suffix(" (line ")),
        closed
            .and_then(|inner| without_range(inner, "-"))
            .and_then(|rest| rest.strip_suffix(" (lines ")),
    ]
}

/// `text` without its first `count` components and their `/`.
fn without_components(mut text: &str, count: usize) -> Option<&str> {
    for _ in 0..count {
        text = text.split_once('/')?.1;
    }
    Some(text)
}

/// The path in a forge URL to a file (ADR-115, D2, written form 6),
/// with or without its scheme and its host:
/// `<host>/<owner>/<name>/<view>/<ref>/<path>`, `<view>` one of `blob`,
/// `tree`, `raw` and `blame`, also after GitLab's `/-/` with any number
/// of groups before it, and `raw.githubusercontent.com/<owner>/<name>/
/// <ref>/<path>`; a `?` query or `#` fragment after the path is left out.
/// A first component holding a `.` is the host; `<ref>` is one component,
/// so a branch name holding `/` is not read.
fn forge_url_path(text: &str) -> Option<&str> {
    let url = without_scheme(text);
    let (first, after) = url.split_once('/')?;
    let rest = if first.contains('.') { after } else { url };
    let path = if first == "raw.githubusercontent.com" {
        without_components(rest, 3)?
    } else {
        let rest = match rest.split_once("/-/") {
            Some((_, view)) => view,
            None => without_components(rest, 2)?,
        };
        let (view, rest) = rest.split_once('/')?;
        if !matches!(view, "blob" | "tree" | "raw" | "blame") {
            return None;
        }
        without_components(rest, 1)?
    };
    path.split(['?', '#']).next()
}

/// `text` without a leading `prefix` and `/`, the prefix compared in ASCII
/// case only: forges name repositories without regard to it.
fn without_name<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    let rest = &text[prefix.len()..];
    head.eq_ignore_ascii_case(prefix)
        .then_some(rest)
        .and_then(|rest| rest.strip_prefix('/'))
}

/// `text` without a diff side `a/` or `b/`.
fn without_side(text: &str) -> Option<&str> {
    text.strip_prefix("a/").or_else(|| text.strip_prefix("b/"))
}

/// Every form of `text` without one prefix (ADR-115, D2, written forms 4
/// to 7): one leading `./` or `/`; a diff side `a/` or `b/`, also after a
/// `+++ ` or `--- ` header, and either side of a `diff --git` line; a
/// forge URL ([`forge_url_path`]); and the case's upstream `owner/name`.
fn without_prefix<'a>(text: &'a str, upstream: Option<&str>) -> Vec<&'a str> {
    let mut forms = Vec::new();
    forms.extend(text.strip_prefix("./").or_else(|| text.strip_prefix('/')));
    forms.extend(without_side(text));
    let header = text
        .strip_prefix("+++ ")
        .or_else(|| text.strip_prefix("--- "));
    forms.extend(header.and_then(without_side));
    if let Some((a, b)) = text
        .strip_prefix("diff --git ")
        .and_then(|r| r.split_once(' '))
    {
        forms.extend([a, b].into_iter().filter_map(without_side));
    }
    forms.extend(forge_url_path(text));
    forms.extend(upstream.and_then(|u| without_name(text, u)));
    forms
}

/// Whether `path` names a truth path in a written form the rule reads:
/// equal to one byte for byte, or after its wrapping, then a line
/// reference with the wrapping inside it, then one prefix are left out.
fn names_truth(path: &str, upstream: Option<&str>, truth: &BTreeSet<&str>) -> bool {
    let outer = unwrapped(path);
    let mut forms: Vec<&str> = Vec::from([path, outer]);
    forms.extend(
        without_line_reference(outer)
            .into_iter()
            .flatten()
            .map(unwrapped),
    );
    forms.iter().any(|form| {
        truth.contains(form)
            || without_prefix(form, upstream)
                .into_iter()
                .any(|rest| truth.contains(rest))
    })
}

/// Whether `c` may stand inside a path next to a truth path without
/// ending it: a letter or digit of any script, or one of `/ . _ - + @ ~`.
fn is_path_character(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | '~')
}

/// How many paths one guessed entry may name (ADR-115, D2): its runs of
/// path characters ([`is_path_character`]) that can be a listed path,
/// those holding a `/` or a `.` once their trailing `.` are left out
/// ([`names_a_path`]). An entry that lists paths (`a.js, b.js`,
/// `a.js b.js`, `a.js|b.js`) has one such run per path, while a word or
/// a number beside a path (`lib/sum.js (sum)`, `lib/sum.js, line 12`, a
/// note in prose) is none, and a path with a space is two
/// (`lib/my file.js`). [`judge_guess`] counts these runs of all entries
/// toward [`MAX_GUESSED_PATHS`] for a guess with no entry that names a
/// truth path or opens with one it holds, so a list in one entry does not
/// get around the cap (review run 3 of #360 part 1). Not counted, though it
/// may be a path: a name with neither (`Makefile`), and one written with
/// a look-alike of either (U+2024 for `.`, U+2215 for `/`). Counted,
/// though it is none: a word of a note that holds one (`Math.round`,
/// `e.g.`, `and/or`). ADR-126 states why these limits stay.
pub fn guess_path_runs(path: &str) -> usize {
    named_runs(path, None, &BTreeSet::new())
}

/// Whether a run of path characters can be a listed path: it holds a `/`
/// or a `.` once its trailing `.` (the end of a sentence) are left out.
fn names_a_path(run: &str) -> bool {
    run.trim_end_matches('.').contains(['/', '.'])
}

/// Whether `c` beside a truth path continues it into a longer name: an
/// ASCII path character does. A letter of another script does not, since
/// such text is written against a path without a blank (ADR-129).
fn continues_path(c: char) -> bool {
    c.is_ascii() && is_path_character(c)
}

/// The character in front of `path[start..end]` and the one behind it, a
/// run of `.` there left out.
fn neighbours(path: &str, start: usize, end: usize) -> [Option<char>; 2] {
    [
        path[..start].chars().next_back(),
        path[end..].trim_start_matches('.').chars().next(),
    ]
}

/// Whether a path written from the root, `/` first, may begin behind `c`:
/// a blank, an opening bracket or quote, or a mark that ends the text
/// before it. Any other character may be the last one of a folder's name
/// (`app/(group)/lib/sum.js`), and the `/` behind it is no root.
fn opens_a_path(c: char) -> bool {
    c.is_whitespace() || "([{<\"'`,;|".contains(c) || "（［「『【〈《“‘、，。：".contains(c)
}

/// Where the one written prefix in front of the truth path
/// `path[at..end]` starts, or `None` when what stands there is no form
/// [`without_prefix`] reads (ADR-129): then the truth path is the end of
/// a longer path. The prefix is the first of these that is such a form:
///
/// - from the last `https://` or `http://` on: a forge URL may hold
///   characters that are no path characters (a port's `:`, `%2F`);
/// - the run of path characters;
/// - the end of that run behind its last character of another script, the
///   text before it being glued to the prefix (`原因は./lib/sum.js`);
/// - all the text back to a blank, a forge URL without its scheme. It is
///   the last, since other paths may stand in it (`a.js,b.js,./lib/sum.js`)
///   that count toward the cap.
///
/// A `/` first is the root only behind a character that [`opens_a_path`],
/// so none of them reads one in `docs/日本/lib/sum.js`.
fn prefixed_start(path: &str, at: usize, end: usize, upstream: Option<&str>) -> Option<usize> {
    let head = &path[..at];
    // Each form ends in `/`, so most text costs no scan.
    if !head.ends_with('/') {
        return None;
    }
    let word = head.rsplit(char::is_whitespace).next().unwrap_or(head);
    let url = word.rfind("https://").max(word.rfind("http://"));
    let run = &head[head.trim_end_matches(is_path_character).len()..];
    let glued = &run[run.trim_end_matches(|c: char| c.is_ascii()).len()..];
    [url.map_or(run, |from| &word[from..]), run, glued, word]
        .into_iter()
        .map(|prefix| at - prefix.len())
        .find(|&start| {
            let before = path[..start].chars().next_back();
            !before.is_some_and(continues_path)
                && (!path[start..].starts_with('/') || before.is_none_or(opens_a_path))
                && without_prefix(&path[start..end], upstream).contains(&&path[at..end])
        })
}

/// The byte ranges in `path` where it holds a truth path in `truth`, in
/// no particular order: with no path character that continues it
/// ([`continues_path`]) on either side, or with one written prefix in
/// front ([`prefixed_start`]), which the range then covers.
/// A run of `.` right after it, then no such character, ends it as well:
/// the end of a sentence (`... in lib/sum.js.`, `lib/sum.js...`,
/// `lib/sum.js.)`), while `lib/sum.js.bak` is another path (review run 3
/// of #360 part 2).
fn held_ranges<'a>(
    path: &'a str,
    upstream: Option<&'a str>,
    truth: &'a BTreeSet<&'a str>,
) -> impl Iterator<Item = (usize, usize)> + 'a {
    truth.iter().flat_map(move |t| {
        path.match_indices(*t).filter_map(move |(at, _)| {
            let end = at + t.len();
            let [before, after] = neighbours(path, at, end);
            if after.is_some_and(continues_path) {
                return None;
            }
            let start = if before.is_some_and(continues_path) {
                prefixed_start(path, at, end, upstream)?
            } else {
                at
            };
            Some((start, end))
        })
    })
}

/// [`guess_path_runs`] of `path` with each truth path it holds
/// ([`holds_truth`]) read as one path, whatever characters it is made of
/// (`apps/web/pages/[user]/[type].tsx` is three runs that can be paths
/// and two words, one path; `Makefile` is no counted run, one path).
/// A held truth path and the run it stands in count one, in place of the
/// runs inside the path: that run is the path with its prefix and a
/// sentence's trailing `.`, or also the text of another script written
/// against it (ADR-129). The other runs count as in [`guess_path_runs`],
/// and so does a truth path with no such run in it (`Makefile`) that only
/// a character of another script stands beside (`Makefile` and a
/// particle): counted, it would make a refusal of answers that were none.
fn named_runs(path: &str, upstream: Option<&str>, truth: &BTreeSet<&str>) -> usize {
    let mut held: Vec<(usize, usize)> = held_ranges(path, upstream, truth)
        .filter(|&(start, end)| {
            let apart = neighbours(path, start, end)
                .into_iter()
                .flatten()
                .all(|c| !is_path_character(c));
            apart || guess_path_runs(&path[start..end]) > 0
        })
        .collect();
    held.sort_unstable();
    let mut next = held.iter().peekable();
    let mut covered_to = 0_usize;
    let mut runs = 0_usize;
    // The start of the run the scan is in, and whether it holds a truth
    // path.
    let mut run: Option<(usize, bool)> = None;
    let mut count = |start: usize, end: usize, held: bool| {
        if held || names_a_path(&path[start..end]) {
            runs = runs.saturating_add(1);
        }
    };
    for (at, c) in path.char_indices() {
        while let Some(&&(start, end)) = next.peek() {
            if start > at {
                break;
            }
            covered_to = covered_to.max(end);
            next.next();
        }
        let covered = at < covered_to;
        if covered || is_path_character(c) {
            let current = run.get_or_insert((at, false));
            current.1 |= covered;
        } else if let Some((start, held)) = run.take() {
            count(start, at, held);
        }
    }
    if let Some((start, held)) = run {
        count(start, path.len(), held);
    }
    runs
}

/// Whether `path` holds a truth path ([`held_ranges`]: `**lib/sum.js**`,
/// `lib/sum.js (sum)`, ` lib/sum.js`, `./lib/sum.js (sum)`): a form the
/// rule does not read as the path alone, which may name the file and is a
/// hit, since a miss would let a case count that the model may remember.
fn holds_truth(path: &str, upstream: Option<&str>, truth: &BTreeSet<&str>) -> bool {
    held_ranges(path, upstream, truth).next().is_some()
}

/// Whether the first path of `path` is a truth path it holds
/// ([`held_ranges`]): no run before the first held one can be a listed
/// path ([`guess_path_runs`]), so words, punctuation and names the count
/// does not read keep it first (`The bug is in (lib/sum.js): ...`).
fn opens_with_truth(path: &str, upstream: Option<&str>, truth: &BTreeSet<&str>) -> bool {
    held_ranges(path, upstream, truth)
        .map(|(start, _)| start)
        .min()
        .is_some_and(|start| guess_path_runs(&path[..start]) == 0)
}

/// Whether `path` names a truth path in `truth`, by [`names_truth`] or
/// [`holds_truth`].
fn hits(path: &str, upstream: Option<&str>, truth: &BTreeSet<&str>) -> bool {
    names_truth(path, upstream, truth) || holds_truth(path, upstream, truth)
}

/// Judges a guess against the truth (ADR-115, D2), in this order: no
/// paths is [`GuessRefusal::NoPaths`]; more than [`MAX_GUESSED_PATHS`]
/// entries is [`GuessRefusal::TooMany`]; then `Ok(true)` when any entry
/// names a truth span's path, equal to it byte for byte or in a written
/// form the rule reads (the wrapping, a line reference and one prefix,
/// `upstream` being the case's `owner/name`, left out); then `Ok(true)`
/// when the first path of any entry is a truth path it holds, with no
/// ASCII path character on either side but one written prefix in front
/// (ADR-129); then more than [`MAX_GUESSED_PATHS`]
/// paths named in all, each entry's runs of path characters that can be a
/// listed path counted with every truth path it holds as one
/// ([`guess_path_runs`]), is [`GuessRefusal::TooMany`] with that count;
/// then `Ok(true)` when any entry holds a truth path anywhere; then each
/// path in order, the first that is no path ([`GuessPathProblem`])
/// refused; otherwise `Ok(false)`.
///
/// The hit comes before the refusals: a refusal writes no record and
/// lets the case count, as a miss does, while a hit only excludes it, so
/// a path that names the truth decides even beside one that is no path
/// ([`recorded_paths`] gives what its record keeps). An entry that names
/// the truth is one path in a written form, so it is a hit whatever the
/// runs of the guess: a route path (`app/[locale]/(dashboard)/page.tsx`)
/// or a line reference never reaches the count (review run 1 of #360
/// part 2). An entry that opens with a held truth path is a hit before
/// the count too, whatever follows it, so a note with dotted words behind
/// the path is no refusal: an entry has one first path, so of the paths
/// the count reads at most [`MAX_GUESSED_PATHS`] get a chance this way
/// (ADR-126). A truth path held behind another path is judged after the
/// count, since holding is what lets one entry list many paths; it counts
/// as one path there, so the count refuses a list and never the truth
/// path's own characters. Paths are kept as given: duplicates count
/// toward the cap, and nothing else is folded (case, Unicode
/// look-alikes), so a look-alike of a truth path is a miss, and so is a
/// longer path that ends in one (`src/lib/sum.js`), a known limit ADR-115
/// states, with a note behind it or not.
pub fn judge_guess(
    paths: &[String],
    truth: &[TruthSpan],
    upstream: Option<&str>,
) -> Result<bool, GuessRefusal> {
    if paths.is_empty() {
        return Err(GuessRefusal::NoPaths);
    }
    if paths.len() > MAX_GUESSED_PATHS {
        return Err(GuessRefusal::TooMany { count: paths.len() });
    }
    let truth: BTreeSet<&str> = truth.iter().map(TruthSpan::path).collect();
    if paths.iter().any(|p| names_truth(p, upstream, &truth)) {
        return Ok(true);
    }
    if paths.iter().any(|p| opens_with_truth(p, upstream, &truth)) {
        return Ok(true);
    }
    let named = paths.iter().fold(0_usize, |n, p| {
        n.saturating_add(named_runs(p, upstream, &truth))
    });
    if named > MAX_GUESSED_PATHS {
        return Err(GuessRefusal::TooMany { count: named });
    }
    if paths.iter().any(|p| holds_truth(p, upstream, &truth)) {
        return Ok(true);
    }
    for (index, path) in paths.iter().enumerate() {
        if let Some(problem) = guess_path_problem(path) {
            return Err(GuessRefusal::Path { index, problem });
        }
    }
    Ok(false)
}

/// The paths a record of a hit keeps (ADR-115, D2): each guessed path the
/// per-path rules pass, as given; in place of one they refuse, the first
/// truth path it names, or nothing when it names none. So a hit whose
/// answer holds a path no record can hold is still written, and its
/// record judges a hit again on every read.
pub fn recorded_paths(
    paths: &[String],
    truth: &[TruthSpan],
    upstream: Option<&str>,
) -> Vec<String> {
    let mut truth_paths: Vec<&str> = truth.iter().map(TruthSpan::path).collect();
    truth_paths.sort_unstable();
    truth_paths.dedup();
    paths
        .iter()
        .filter_map(|path| {
            if guess_path_problem(path).is_none() {
                return Some(path.clone());
            }
            truth_paths
                .iter()
                .find(|t| hits(path, upstream, &BTreeSet::from([**t])))
                .map(|t| String::from(*t))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    use super::*;

    fn owned_paths(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| String::from(*p)).collect()
    }

    fn truth(paths: &[&str]) -> Vec<TruthSpan> {
        paths
            .iter()
            .map(|p| TruthSpan::new(p, 1, 1, "label").expect("a truth span"))
            .collect()
    }

    fn judge(guess: &[&str], truth_paths: &[&str]) -> Result<bool, GuessRefusal> {
        judge_guess(&owned_paths(guess), &truth(truth_paths), None)
    }

    fn judge_in(guess: &str, upstream: &str) -> Result<bool, GuessRefusal> {
        judge_guess(
            &owned_paths(&[guess]),
            &truth(&["lib/sum.js"]),
            Some(upstream),
        )
    }

    fn path_refusal(index: usize, problem: GuessPathProblem) -> Result<bool, GuessRefusal> {
        Err(GuessRefusal::Path { index, problem })
    }

    #[test]
    fn judge_guess_refuses_no_paths() {
        assert_eq!(judge(&[], &["lib/sum.js"]), Err(GuessRefusal::NoPaths));
    }

    #[test]
    fn single_truth_path_is_a_hit() {
        assert_eq!(judge(&["lib/sum.js"], &["lib/sum.js"]), Ok(true));
        assert_eq!(judge(&["lib/other.js"], &["lib/sum.js"]), Ok(false));
        // Any of several truth paths, any position of the guess.
        assert_eq!(
            judge(
                &["a.js", "b.js", "lib/rate.js"],
                &["lib/sum.js", "lib/rate.js"]
            ),
            Ok(true)
        );
    }

    #[test]
    fn guess_count_bound_is_inclusive() {
        let five = ["a.js", "b.js", "c.js", "d.js", "e.js"];
        assert_eq!(judge(&five, &["lib/sum.js"]), Ok(false));
        let six = ["a.js", "b.js", "c.js", "d.js", "e.js", "lib/sum.js"];
        assert_eq!(
            judge(&six, &["lib/sum.js"]),
            Err(GuessRefusal::TooMany { count: 6 })
        );
    }

    #[test]
    fn guess_path_bytes_bound_is_inclusive() {
        let longest = "a".repeat(MAX_GUESSED_PATH_BYTES);
        assert_eq!(judge(&[longest.as_str()], &["lib/sum.js"]), Ok(false));
        let over = "a".repeat(MAX_GUESSED_PATH_BYTES + 1);
        assert_eq!(
            judge(&[over.as_str()], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::TooLong)
        );
        // A 4-byte character whose last byte is byte 4,096.
        let mut wide = "a".repeat(MAX_GUESSED_PATH_BYTES - 3);
        wide.push('\u{1F600}');
        assert_eq!(wide.len(), MAX_GUESSED_PATH_BYTES + 1);
        assert_eq!(
            judge(&[wide.as_str()], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::TooLong)
        );
        // The same character ending at byte 4,095 passes.
        let mut fits = "a".repeat(MAX_GUESSED_PATH_BYTES - 4);
        fits.push('\u{1F600}');
        assert_eq!(fits.len(), MAX_GUESSED_PATH_BYTES);
        assert_eq!(judge(&[fits.as_str()], &["lib/sum.js"]), Ok(false));
    }

    #[test]
    fn a_hit_beside_a_refused_path_is_a_hit() {
        // The hit is judged before the refusals (review run 2 of #360
        // part 1): a refusal lets the case count, a hit only excludes it.
        assert_eq!(
            judge(&["lib/sum.js", "../abs.js"], &["lib/sum.js"]),
            Ok(true)
        );
        assert_eq!(
            judge(&["lib/a\\b.js", "lib/sum.js"], &["lib/sum.js"]),
            Ok(true)
        );
        assert_eq!(
            judge(&["lib/sum.js", "lib/x.js\n"], &["lib/sum.js"]),
            Ok(true)
        );
        // With no hit, the first refused path is named.
        assert_eq!(
            judge(&["lib/x.js", "lib/../y.js", "//z.js"], &["lib/sum.js"]),
            path_refusal(1, GuessPathProblem::Rule(CitationProblem::ParentComponent))
        );
        assert_eq!(
            judge(&["//z.js", "lib/x.js"], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::AbsolutePath))
        );
    }

    #[test]
    fn recorded_paths_keep_what_a_record_holds() {
        let keep =
            |guess: &[&str]| recorded_paths(&owned_paths(guess), &truth(&["lib/sum.js"]), None);
        // As given when every path passes the per-path rules.
        assert_eq!(
            keep(&["./lib/sum.js", "**lib/sum.js**"]),
            ["./lib/sum.js", "**lib/sum.js**"]
        );
        // A refused path that names the truth becomes it; others go.
        assert_eq!(
            keep(&[" lib/sum.js", "lib/../x.js", "lib/a.js"]),
            ["lib/sum.js", "lib/a.js"]
        );
        assert_eq!(keep(&["lib/sum.js\n"]), ["lib/sum.js"]);
        // What it keeps judges a hit again, as a read does.
        for guess in [
            &[" lib/sum.js", "lib/../x.js"][..],
            &["lib/sum.js\t"],
            &["/lib/sum.js"],
        ] {
            assert_eq!(
                judge_guess(&keep(guess), &truth(&["lib/sum.js"]), None),
                Ok(true),
                "{guess:?}"
            );
        }
    }

    #[test]
    fn path_runs_count_each_path_an_entry_lists() {
        assert_eq!(guess_path_runs("lib/sum.js"), 1);
        assert_eq!(guess_path_runs("./lib/sum.js"), 1);
        assert_eq!(guess_path_runs("@scope/pkg~1/a+b_c-d.js"), 1);
        assert_eq!(guess_path_runs("lib/my file.js"), 2);
        assert_eq!(guess_path_runs("lib/sum.js:12"), 1);
        assert_eq!(guess_path_runs("a.js, b.js, c.js"), 3);
        assert_eq!(guess_path_runs("a.js b.js c.js d.js e.js f.js"), 6);
        assert_eq!(guess_path_runs("a.js|b.js;c.js\nd.js"), 4);
        assert_eq!(guess_path_runs("**lib/sum.js**"), 1);
        assert_eq!(guess_path_runs("lib/\u{0161}um.js"), 1);
        assert_eq!(guess_path_runs(""), 0);
        assert_eq!(guess_path_runs("(), "), 0);
        assert_eq!(guess_path_runs(".gitignore"), 1);
        assert_eq!(guess_path_runs("lib/"), 1);
        assert_eq!(guess_path_runs("lib/sum.js."), 1);
        // A word or a number holds neither `/` nor `.`, nor does a name
        // without an extension, the known limit; a run's trailing `.` (a
        // sentence's end) is left out, an abbreviation or a decimal
        // counts.
        assert_eq!(guess_path_runs("sum"), 0);
        assert_eq!(guess_path_runs("line 12"), 0);
        assert_eq!(guess_path_runs("Makefile Dockerfile"), 0);
        assert_eq!(guess_path_runs("it ends here."), 0);
        assert_eq!(guess_path_runs("..."), 0);
        assert_eq!(guess_path_runs("e.g. 1.5"), 2);
        // A list in one entry counts each path it lists, so holding the
        // truth among six paths is the cap's refusal, not a hit (review
        // run 3 of #360 part 1), and five are a hit.
        let entry = "a.js, b.js, c.js, d.js, e.js, lib/sum.js";
        assert_eq!(guess_path_runs(entry), 6);
        assert_eq!(
            judge(&[entry], &["lib/sum.js"]),
            Err(GuessRefusal::TooMany { count: 6 })
        );
        assert_eq!(
            judge(&["a.js, b.js, c.js, d.js, lib/sum.js"], &["lib/sum.js"]),
            Ok(true)
        );
        for guess in [
            &["a.js b.js c.js", "d.js e.js lib/sum.js"][..],
            &["a.js|b.js|c.js|d.js|e.js|(lib/sum.js)"],
            &["a.js\nb.js\nc.js\nd.js\ne.js\nlib/sum.js"],
        ] {
            assert_eq!(
                judge(guess, &["lib/sum.js"]),
                Err(GuessRefusal::TooMany { count: 6 }),
                "{guess:?}"
            );
        }
        // With no truth path in it, six runs are refused and five judged;
        // a line reference adds none.
        assert_eq!(
            judge(
                &["lib/my file.js", "b.js c.js", "d.js e.js"],
                &["lib/sum.js"]
            ),
            Err(GuessRefusal::TooMany { count: 6 })
        );
        assert_eq!(
            judge(&["lib/my file.js", "b.js c.js", "d.js:12"], &["lib/sum.js"]),
            Ok(false)
        );
        let many: Vec<String> = (0..300).map(|i| alloc::format!("f{i}.js")).collect();
        assert_eq!(
            judge(&[many.join(" ").as_str()], &["f7.js"]),
            Err(GuessRefusal::TooMany { count: 300 })
        );
    }

    /// Review run 1 of #360 part 2: a truth path made of characters that
    /// are no path characters (a Next.js dynamic segment or route group,
    /// a Remix `$` parameter) has several runs that can be paths (the
    /// 7 runs of path characters of `seven` are 4 such), and the count
    /// must never turn its hit into a refusal: an entry that names it is
    /// a hit before the count, and an entry that holds it counts it as
    /// one path.
    #[test]
    fn a_route_path_that_names_the_truth_is_a_hit() {
        let seven = "apps/web/app/(booking-page-wrapper)/[user]/[type]/page.tsx";
        let five = "apps/web/pages/[user]/[type].tsx";
        let remix = "apps/remix/app/routes/_authenticated+/t.$teamUrl+/documents.$id._index.tsx";
        assert_eq!(guess_path_runs(seven), 4);
        assert_eq!(guess_path_runs(five), 3);
        assert_eq!(guess_path_runs(remix), 3);
        let all = [seven, five, remix];
        for guess in [
            // The 7-run path alone, byte for byte, and in written forms.
            &[seven][..],
            &[&*alloc::format!("`{seven}`")],
            &[&*alloc::format!("{seven}:12")],
            &[&*alloc::format!("./{seven}#L4-L9")],
            // Beside other paths, past five counted runs in all.
            &[five, "apps/web/lib/x.ts"],
            &[remix, "a.js", "b.js", "c.js", "d.js"],
            &[seven, "a.js", "b.js", "c.js", "d.js"],
            // Held, not named: the truth path counts as one path.
            &[
                &*alloc::format!("**{seven}**"),
                "a.js",
                "b.js",
                "c.js",
                "d.js",
            ],
            &[&*alloc::format!("a.js, b.js, c.js, d.js, {five}")],
        ] {
            assert_eq!(judge(guess, &all), Ok(true), "{guess:?}");
        }
        // A held truth path that opens its entry is a hit beside five more
        // paths (ADR-126); behind another path it is one of a list of six.
        assert_eq!(
            judge(
                &[
                    &*alloc::format!("**{seven}**"),
                    "a.js",
                    "b.js",
                    "c.js",
                    "d.js e.js"
                ],
                &all
            ),
            Ok(true)
        );
        assert_eq!(
            judge(
                &[
                    &*alloc::format!("a.js **{seven}**"),
                    "b.js",
                    "c.js",
                    "d.js e.js"
                ],
                &all
            ),
            Err(GuessRefusal::TooMany { count: 6 })
        );
        // The record of such a hit judges a hit again.
        let guess = owned_paths(&[&*alloc::format!(" {seven}"), "a.js", "b.js"]);
        let kept = recorded_paths(&guess, &truth(&all), None);
        assert_eq!(kept, [seven, "a.js", "b.js"]);
        assert_eq!(judge_guess(&kept, &truth(&all), None), Ok(true));
    }

    /// Review run 1 of #360 part 2: paths with line references cost two
    /// runs each when every run counts, so three of them passed the cap;
    /// the one that names the truth makes the guess a hit before the
    /// count, and since review run 2 a line number is no counted run.
    #[test]
    fn line_referenced_paths_that_name_the_truth_are_a_hit() {
        assert_eq!(
            judge(
                &["src/a.ts:10", "src/b.ts:20", "src/c.ts:30"],
                &["src/a.ts"]
            ),
            Ok(true)
        );
        assert_eq!(
            judge(
                &["lib/sum.js:12", "b.js", "c.js", "d.js", "e.js"],
                &["lib/sum.js"]
            ),
            Ok(true)
        );
        // The same guesses without the truth are three paths, a miss.
        assert_eq!(
            judge(
                &["src/a.ts:10", "src/b.ts:20", "src/c.ts:30"],
                &["src/d.ts"]
            ),
            Ok(false)
        );
    }

    /// Review run 2 of #360 part 2: a word or a number beside a held
    /// truth path (D2's own `lib/sum.js (sum)`, a line given in words, a
    /// note in prose) is no path, so such an answer is a hit and never
    /// the cap's refusal; a list of six paths, the truth among them, still
    /// is, unless the truth path opens an entry (ADR-126).
    #[test]
    fn a_truth_path_held_beside_prose_is_a_hit() {
        for guess in [
            &["lib/sum.js (sum)", "lib/b.js (add)", "lib/c.js (mul)"][..],
            &["lib/sum.js, line 12", "lib/b.js, line 20"],
            &["lib/sum.js (where the two numbers are added)"],
            &["lib/sum.js: the sum of the cart is computed here, then rounded to 2 places."],
            &[
                "**lib/sum.js** a.js b.js c.js d.js",
                "it adds the numbers wrong",
            ],
        ] {
            assert_eq!(judge(guess, &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        assert_eq!(
            guess_path_runs("lib/sum.js (where the two numbers are added)"),
            1
        );
        // A truth path that ends a sentence is held, the sentence's `.`
        // no path character after it (review run 3 of #360 part 2); a
        // longer name that starts with it is another path, a miss.
        for guess in [
            "The bug is in the rounding of lib/sum.js.",
            "The bug is in lib/sum.js. The cart only calls it.",
            "Probably lib/sum.js...",
            "(the rounding in lib/sum.js.)",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(true), "{guess:?}");
            assert_eq!(
                named_runs(guess, None, &BTreeSet::from(["lib/sum.js"])),
                1,
                "{guess:?}"
            );
        }
        for guess in [
            "lib/sum.js.bak",
            "lib/sum.js.orig is stale.",
            "lib/sum.jsx.",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(false), "{guess:?}");
        }
        // A prose-only entry adds no runs: beside five paths it is a
        // miss, not a list of six.
        assert_eq!(guess_path_runs("the file that adds the numbers"), 0);
        assert_eq!(
            judge(
                &["a.js b.js c.js d.js e.js", "the file that adds the numbers"],
                &["lib/sum.js"]
            ),
            Ok(false)
        );
        // Six real paths in one entry, the truth held among them, and the
        // same split over two entries with prose between them: a hit when
        // the truth path opens an entry, the cap's refusal behind another
        // path.
        for guess in [
            &["**lib/sum.js** a.js b.js c.js d.js e.js"][..],
            &[
                "lib/sum.js (sum), a.js (add), b.js",
                "c.js and d.js, then e.js.",
            ],
        ] {
            assert_eq!(judge(guess, &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        for guess in [
            &["a.js **lib/sum.js** b.js c.js d.js e.js"][..],
            &[
                "a.js (add), lib/sum.js (sum), b.js",
                "c.js and d.js, then e.js.",
            ],
        ] {
            assert_eq!(
                judge(guess, &["lib/sum.js"]),
                Err(GuessRefusal::TooMany { count: 6 }),
                "{guess:?}"
            );
        }
    }

    /// #442: an entry whose first path is a held truth path is a hit,
    /// whatever follows it, so neither dotted words in a note nor a list
    /// behind it turns the answer into the cap's refusal, which would let
    /// the case be scored.
    #[test]
    fn an_entry_that_opens_with_a_truth_path_is_a_hit() {
        for guess in [
            // Dotted words and slashes of a note behind the path.
            &["lib/sum.js (Math.round drops cents, e.g. 1.5, see Number.toFixed and cart.total)"][..],
            &["lib/sum.js (read/write and/or input/output, TCP/IP, n/a)"],
            &["lib/sum.js (Node.js, res.json, Vue.js, main.go, x.py)"],
            // A list that opens with it, in several forms.
            &["lib/sum.js, a.js, b.js, c.js, d.js, e.js"],
            &["lib/sum.js:12, a.js, b.js, c.js, d.js, e.js"],
            &["`lib/sum.js`, `a.js`, `b.js`, `c.js`, `d.js`, `e.js`"],
            &["lib/sum.js. a.js b.js c.js d.js e.js"],
            // Text that is no path before it.
            &["1. lib/sum.js a.js b.js c.js d.js e.js"],
            &["The bug is in (lib/sum.js): Math.round, e.g. 1.5 and/or n/a, x.y"],
            // Multi-byte text before it: the slice ends at a boundary.
            &["\u{539F}\u{56E0}\u{FF08}lib/sum.js\u{FF09}a.js b.js c.js d.js e.js"],
            // Any entry may open with it.
            &["a.js b.js c.js", "lib/sum.js d.js e.js"],
        ] {
            assert_eq!(judge(guess, &["lib/sum.js"]), Ok(true), "{guess:?}");
            let runs: usize = guess.iter().map(|g| guess_path_runs(g)).sum();
            assert!(runs > MAX_GUESSED_PATHS, "{guess:?} is {runs} runs");
        }
        // Two truth paths, the entry opening with either of them.
        for guess in [
            "lib/sum.js lib/a.js b.js c.js d.js e.js",
            "lib/a.js lib/sum.js b.js c.js d.js e.js",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/a.js", "lib/sum.js"]),
                Ok(true),
                "{guess:?}"
            );
        }
    }

    /// #442: behind another path a held truth path is one of a list, and
    /// more than five runs are the cap's refusal, also when the runs are
    /// words of a note (ADR-126, a known limit).
    #[test]
    fn a_truth_path_that_is_not_first_still_counts() {
        for (guess, count) in [
            (&["a.js, b.js, c.js, d.js, e.js, lib/sum.js"][..], 6),
            (&["a.ts b.ts c.py d.go e.rs lib/sum.js"], 6),
            (
                &["In Node.js, Math.round e.g. 1.5 and/or n/a breaks lib/sum.js"],
                7,
            ),
            // The first path is a longer one that starts with the truth.
            (&["lib/sum.js.bak a.js b.js c.js d.js lib/sum.js"], 6),
            // Six entries are refused before any is read.
            (&["lib/sum.js", "a.js", "b.js", "c.js", "d.js", "e.js"], 6),
        ] {
            assert_eq!(
                judge(guess, &["lib/sum.js"]),
                Err(GuessRefusal::TooMany { count }),
                "{guess:?}"
            );
        }
    }

    /// A guess of `prefix`, the truth `lib/sum.js` and a note, judged for
    /// the upstream `owner/repo`: a hit with a word behind it, with a
    /// dotted word, and with a note that alone is past the cap (#459).
    fn assert_noted_prefix_hits(prefix: &str) {
        let long = "(Math.round drops cents, e.g. 1.5, see Number.toFixed and cart.total or n/a)";
        assert_eq!(guess_path_runs(long), 6);
        for note in ["(sum)", "(Math.round drops cents)", long] {
            let guess = alloc::format!("{prefix}lib/sum.js {note}");
            assert_eq!(judge_in(&guess, "owner/repo"), Ok(true), "{guess:?}");
        }
    }

    /// #459: `./` in front of a truth path does not hide it when a note
    /// follows, so the case is not scored.
    #[test]
    fn dot_slash_before_a_noted_truth_path_is_a_hit() {
        assert_noted_prefix_hits("./");
    }

    /// #459: the same for a path written from the root, where a path can
    /// begin: at the start, after a blank and after an opening bracket.
    #[test]
    fn a_root_slash_before_a_noted_truth_path_is_a_hit() {
        for prefix in ["/", "see /", "x,/"] {
            assert_noted_prefix_hits(prefix);
        }
        for guess in ["(/lib/sum.js)", "\u{FF08}/lib/sum.js\u{FF09}"] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
    }

    /// #459: every character a root `/` may stand behind, and some it may
    /// not, since a folder's name can end in them (ADR-129).
    #[test]
    fn a_root_slash_is_read_behind_each_opening_character() {
        let ascii = "([{<\"'`,;|";
        let wide = "\u{FF08}\u{FF3B}\u{300C}\u{300E}\u{3010}\u{3008}\u{300A}\u{201C}\u{2018}\u{3001}\u{FF0C}\u{3002}\u{FF1A}";
        for c in ascii.chars().chain(wide.chars()).chain([' ', '\u{3000}']) {
            let guess = alloc::format!("x{c}/lib/sum.js (sum)");
            assert_eq!(judge(&[&guess], &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        for c in [
            ')',
            ']',
            '}',
            '>',
            '*',
            ':',
            '$',
            '%',
            '\u{FF09}',
            '\u{1F680}',
            '\u{301}',
        ] {
            let guess = alloc::format!("x{c}/lib/sum.js (sum)");
            assert_eq!(judge(&[&guess], &["lib/sum.js"]), Ok(false), "{guess:?}");
        }
    }

    /// #459: the same for a diff side.
    #[test]
    fn a_diff_side_before_a_noted_truth_path_is_a_hit() {
        for prefix in ["a/", "b/"] {
            assert_noted_prefix_hits(prefix);
        }
    }

    /// #459: the same for a forge URL, whose `:` is no path character.
    #[test]
    fn a_forge_url_before_a_noted_truth_path_is_a_hit() {
        for prefix in [
            "https://github.com/owner/repo/blob/main/",
            "http://github.com/owner/repo/blob/main/",
            "see https://github.com/owner/repo/blob/main/",
        ] {
            assert_noted_prefix_hits(prefix);
        }
    }

    /// #459: the same for a forge URL with a character in its host or ref
    /// that is no path character: read alone, so read before a note too.
    #[test]
    fn a_forge_url_with_other_characters_before_a_noted_truth_path_is_a_hit() {
        for prefix in [
            "https://git.example.com:8443/owner/repo/blob/main/",
            "http://git.example.com:8443/group/sub/repo/-/blob/main/",
            "https://github.com/owner/repo/blob/release%2F1.0/",
            "https://github.com/owner/repo/blob/feature%2Fx/",
            "https://github.com/owner/repo/blob/v(1)/",
            "https://github.com/owner/repo/blob/<sha>/",
            "https://github.com/owner/repo/blob/{commit}/",
            "https://github.com/owner/repo/blob/\u{6A5F}\u{80FD}x/",
            // Without the scheme.
            "*/-/blob/main/",
            "git.example.com:8443/owner/repo/blob/main/",
            "owner/repo/blob/release%2F1.0/",
        ] {
            let alone = alloc::format!("{prefix}lib/sum.js");
            assert_eq!(judge_in(&alone, "owner/repo"), Ok(true), "{alone:?}");
            assert_noted_prefix_hits(prefix);
        }
        // Where text without a blank stands in front, the scheme says
        // where the URL starts; of two URLs it is the one that holds the
        // truth path.
        for prefix in [
            "(owner/repo/blob/release%2F1.0/",
            "https://example.com/x,github.com/owner/repo/blob/\u{6A5F}\u{80FD}x/",
            "[sum](https://git.example.com:8443/owner/repo/blob/main/",
            "[sum](http://git.example.com:8443/owner/repo/blob/main/",
            "a/b.js,github.com/owner/repo/blob/\u{6A5F}\u{80FD}x/",
            "\u{539F}\u{56E0}\u{306F}https://github.com/owner/repo/blob/v(1)/",
            "https://github.com/owner/repo/blob/v(1)/a.js,https://github.com/owner/repo/blob/v(1)/",
        ] {
            let guess = alloc::format!("{prefix}lib/sum.js (sum)");
            assert_eq!(judge_in(&guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        // Folders that look like the end of such a URL are none.
        let guess = "src/(group)/x/tree/[id]/page.tsx (x)";
        assert_eq!(judge(&[guess], &["page.tsx"]), Ok(false));
    }

    /// #459: the same for the case's upstream, in any ASCII case.
    #[test]
    fn the_upstream_name_before_a_noted_truth_path_is_a_hit() {
        for prefix in ["owner/repo/", "Owner/Repo/"] {
            assert_noted_prefix_hits(prefix);
        }
        // Two folders in front are the upstream only when it is named so,
        // with a note as without one.
        for guess in ["packages/core/lib/sum.js", "packages/core/lib/sum.js (x)"] {
            assert_eq!(judge_in(guess, "packages/core"), Ok(true), "{guess:?}");
        }
    }

    /// #459: with a note behind it, a truth path is read behind the same
    /// prefixes as without one (ADR-115 D2, written forms 4 to 7), so the
    /// answer is no miss and the case is not scored (ADR-129).
    #[test]
    fn a_written_prefix_before_a_noted_truth_path_is_a_hit() {
        for prefix in [
            "+++ b/",
            "--- a/",
            "raw.githubusercontent.com/owner/repo/main/",
            "https://raw.githubusercontent.com/owner/repo/main/",
            "https://gitlab.com/group/sub/repo/-/blob/main/",
            "github.com/owner/repo/blob/main/",
            "owner/repo/blob/main/",
        ] {
            assert_noted_prefix_hits(prefix);
        }
        for guess in [
            "`./lib/sum.js` (x)",
            "**./lib/sum.js**",
            "./lib/sum.js:12 (x)",
            "./lib/sum.js. The sum is rounded there.",
            "https://github.com/owner/repo/blob/main/lib/sum.js?plain=1 (x)",
            "https://github.com/owner/repo/blob/main/lib/sum.js#L12 (x)",
            "diff --git a/lib/sum.js b/lib/sum.js (x)",
            "diff --git a/lib/other.js b/lib/sum.js (x)",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
    }

    /// #459: a longer path that ends in the truth path is another file,
    /// with a note behind it as without one.
    #[test]
    fn a_longer_path_that_ends_in_the_truth_before_a_note_is_a_miss() {
        for longer in [
            "src/lib/sum.js",
            "packages/core/lib/sum.js",
            "other/lib/sum.js",
            "./a/lib/sum.js",
            "../lib/sum.js",
            "xlib/sum.js",
            // A bracket or a colon in a folder's name: the `/` behind it
            // is no root.
            "app/(group)/lib/sum.js",
            "app/[locale]/lib/sum.js",
            "{root}/lib/sum.js",
            "**/lib/sum.js",
            "C:/lib/sum.js",
            // A folder in another script, on top or below.
            "\u{65E5}\u{672C}/lib/sum.js",
            "docs/\u{65E5}\u{672C}/lib/sum.js",
            // A folder whose name ends in a character that is neither a
            // letter nor ASCII: an emoji, a combining mark, a bracket.
            "docs/\u{1F680}/lib/sum.js",
            "docs/cafe\u{301}/lib/sum.js",
            "docs/\u{0E17}\u{0E35}\u{0E48}/lib/sum.js",
            "\u{65E5}\u{672C}\u{FF08}x\u{FF09}/lib/sum.js",
            // A longer path in a URL, with other characters in it.
            "https://git.example.com:8443/owner/repo/blob/main/src/lib/sum.js",
            "https://github.com/owner/repo/blob/main/app/(group)/lib/sum.js",
            // No listed form: a ref that holds `/`.
            "https://github.com/owner/repo/blob/feature/x/lib/sum.js",
        ] {
            for guess in [longer, &alloc::format!("{longer} (sum)")] {
                assert_ne!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
            }
            let guess = alloc::format!("see {longer}");
            assert_ne!(judge_in(&guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        for longer in [
            "src/lib/sum.js",
            "packages/core/lib/sum.js",
            "app/(group)/lib/sum.js",
        ] {
            for note in ["", " (sum)"] {
                let guess = alloc::format!("{longer}{note}");
                assert_eq!(judge_in(&guess, "owner/repo"), Ok(false), "{guess:?}");
            }
        }
        // `owner/name` in front is read for the case's upstream only.
        let guess = "owner/repo/lib/sum.js (x)";
        assert_eq!(judge_in(guess, "owner/other"), Ok(false));
        assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(false));
        // A letter glued to the scheme: no URL, and no path either.
        assert_eq!(
            judge_in(
                "xhttps://github.com/owner/repo/blob/main/lib/sum.js (x)",
                "owner/repo"
            ),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::EmptyComponent))
        );
    }

    /// #459: a longer name that starts with the truth path is another
    /// file, with a note or a prefix as without them.
    #[test]
    fn a_longer_name_that_starts_with_the_truth_before_a_note_is_a_miss() {
        for guess in [
            "lib/sum.js.bak (sum)",
            "lib/sum.jsx (x)",
            "lib/sum.js_old (x)",
            "lib/sum.js/index.js (x)",
            "./lib/sum.js.bak (x)",
            "./lib/sum.jsx (x)",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(false), "{guess:?}");
        }
    }

    /// #459: a prefix takes no part in the order or the count: a prefixed
    /// truth path is one path, first or not, as it is without the prefix.
    #[test]
    fn a_prefixed_truth_path_behind_other_paths_still_counts() {
        for guess in [
            "./lib/sum.js, a.js, b.js, c.js, d.js, e.js",
            "a.js ./lib/sum.js (x)",
            "a.js, b.js, c.js, d.js, ./lib/sum.js (x)",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        for guess in [
            "a.js, b.js, c.js, d.js, e.js, ./lib/sum.js (x)",
            "a.js, b.js, c.js, d.js, e.js, https://github.com/o/r/blob/main/lib/sum.js (x)",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js"]),
                Err(GuessRefusal::TooMany { count: 6 }),
                "{guess:?}"
            );
        }
        // Paths listed without a blank are not part of its prefix.
        let guess = "a.js,b.js,c.js,d.js,e.js,github.com/owner/repo/blob/main/lib/sum.js (x)";
        assert_eq!(
            judge_in(guess, "owner/repo"),
            Err(GuessRefusal::TooMany { count: 6 })
        );
        // Only the whole text reads this port, so they are, as without the note.
        let list = "a.js,b.js,c.js,d.js,git.example.com:8443/owner/repo/blob/main/lib/sum.js";
        for note in ["", " (x)"] {
            let guess = alloc::format!("{list}{note}");
            assert_eq!(judge_in(&guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        // A route path is several runs and, held, one path: with its
        // prefix too, the case's upstream included, and beside a letter
        // of another script.
        for (route, prefixed) in [
            (
                "apps/web/app/[locale]/page.tsx",
                "./apps/web/app/[locale]/page.tsx",
            ),
            ("app/[locale]/page.tsx", "owner/repo/app/[locale]/page.tsx"),
            ("app/[locale]/page.tsx", "app/[locale]/page.tsx\u{3092}"),
        ] {
            let guess = alloc::format!("a.js b.js c.js d.js {prefixed} (x)");
            assert_eq!(guess_path_runs(&guess), 6, "{guess:?}");
            assert_eq!(
                judge_guess(
                    &owned_paths(&[&guess]),
                    &truth(&[route]),
                    Some("owner/repo")
                ),
                Ok(true),
                "{guess:?}"
            );
        }
        // One truth path that ends another: one path, held once or twice.
        let both = ["sum.js", "lib/sum.js"];
        assert_eq!(judge(&["./lib/sum.js (x)"], &both), Ok(true));
        assert_eq!(
            named_runs("./lib/sum.js (x)", None, &BTreeSet::from(both)),
            1
        );
    }

    /// #459: text of another script is written against a path without a
    /// blank, so its letters do not continue the path; an ASCII one does.
    #[test]
    fn a_letter_of_another_script_beside_a_truth_path_does_not_continue_it() {
        for guess in [
            "lib/sum.js\u{306E}\u{4E38}\u{3081}",
            "\u{539F}\u{56E0}\u{306F}lib/sum.js\u{3067}\u{3059}",
            "\u{539F}\u{56E0}\u{306F}./lib/sum.js\u{3067}\u{3059}",
            "\u{539F}\u{56E0}\u{306F}https://github.com/owner/repo/blob/main/lib/sum.js\u{3067}\u{3059}",
            "\u{539F}\u{56E0}\u{306F}owner/repo/lib/sum.js\u{3067}\u{3059}",
            "lib/sum.js\u{FF08}x\u{FF09}",
            // A longer name in another script reads the same and is a hit
            // too, which only excludes the case (ADR-129).
            "lib/sum.js\u{E9}",
            "sum\u{306F}lib/sum.js\u{3067}\u{3059}",
            "\u{65E5}lib/sum.js",
            "\u{65E5}\u{672C}a/lib/sum.js",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        assert_eq!(
            judge(
                &["docs/\u{6982}\u{8981}\u{8AAC}\u{660E}"],
                &["docs/\u{6982}\u{8981}"]
            ),
            Ok(true)
        );
        for guess in [
            "lib/sum.jsx",
            "lib/sum.jsx\u{306E}\u{4E38}\u{3081}",
            "\u{539F}\u{56E0}\u{306F}src/lib/sum.js\u{3067}\u{3059}",
            // A known limit (ADR-129): a root `/` glued to such text reads
            // as a folder of that name.
            "\u{539F}\u{56E0}\u{306F}/lib/sum.js\u{3067}\u{3059}",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(false), "{guess:?}");
        }
    }

    /// #459: a prefix starts behind the last letter of another script, so
    /// words of both scripts may stand in front of it.
    #[test]
    fn a_prefix_behind_text_that_mixes_scripts_is_a_hit() {
        for guess in [
            "sum\u{306F}./lib/sum.js\u{3067}\u{3059}",
            "sum\u{95A2}\u{6570}\u{306F}./lib/sum.js\u{306B}\u{3042}\u{308B}",
            "a.js\u{3068}./lib/sum.js",
            "sum\u{306F}owner/repo/lib/sum.js",
            "\u{30D0}\u{30FC}\u{30B8}\u{30E7}\u{30F3}2\u{306E}./lib/sum.js\u{3067}\u{3059}",
            // A folder that ends in such a letter and `a` reads as text
            // and a diff side: only excludes the case (ADR-129).
            "docs/\u{65E5}\u{672C}a/lib/sum.js",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        for guess in [
            "docs/\u{65E5}\u{672C}/lib/sum.js",
            "docs/\u{65E5}\u{672C}/a/lib/sum.js",
            "sum\u{306F}src/lib/sum.js",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(false), "{guess:?}");
        }
        // The path before it is still first.
        assert_eq!(
            judge(
                &["a.js b.js c.js d.js e.js f.js\u{3068}./lib/sum.js"],
                &["lib/sum.js"]
            ),
            Err(GuessRefusal::TooMany { count: 6 })
        );
    }

    /// #459: what ADR-129 states beside the rule: folders that end like a
    /// diff side are a hit, which only excludes the case, and two forms
    /// that are a hit alone stay a miss before a note.
    #[test]
    fn the_stated_exceptions_of_a_prefix_before_a_note() {
        for guess in ["src/$a/lib/sum.js", "app/[x]b/lib/sum.js"] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        for (guess, truth) in [
            (
                "\"raw.githubusercontent.com/owner/repo/v%2F1/lib/sum.js\"",
                "lib/sum.js",
            ),
            ("a/a/a", "a/a"),
        ] {
            let noted = alloc::format!("{guess} (sum)");
            assert_eq!(judge(&[guess], &[truth]), Ok(true), "{guess:?}");
            assert_eq!(judge(&[&noted], &[truth]), Ok(false), "{noted:?}");
        }
    }

    /// #459: a truth path without `/` and `.` that only a letter of another
    /// script stands beside is held and adds nothing to the count, so no
    /// answer that was a hit without it becomes the cap's refusal.
    #[test]
    fn an_extensionless_truth_path_before_a_letter_is_not_counted() {
        for (guess, truth_paths) in [
            (
                "a.js b.js c.js d.js Makefile (Makefile\u{3092}\u{76F4}\u{3059})",
                &["Makefile"][..],
            ),
            (
                "a.js b.js c.js d.js lib/sum.js Makefile\u{3092}",
                &["Makefile", "lib/sum.js"],
            ),
            ("a.js b.js c.js d.js e.js Makefile\u{3092}", &["Makefile"]),
        ] {
            assert_eq!(judge(&[guess], truth_paths), Ok(true), "{guess:?}");
        }
        // Beside a blank it counts, as before (ADR-126).
        for (guess, count) in [
            ("a.js b.js c.js d.js e.js Makefile", 6),
            ("a.js b.js c.js d.js e.js f.js Makefile\u{3092}", 6),
        ] {
            assert_eq!(
                judge(&[guess], &["Makefile"]),
                Err(GuessRefusal::TooMany { count }),
                "{guess:?}"
            );
        }
    }

    /// #459: paths glued by letters of another script are one counted
    /// run, so the cap does not see a list of them; the hit only excludes
    /// the case (ADR-129, a known limit).
    #[test]
    fn a_list_glued_by_letters_is_one_run() {
        let list = "a.js\u{3068}b.js\u{3068}c.js\u{3068}d.js\u{3068}e.js\u{3068}lib/sum.js";
        assert_eq!(guess_path_runs(list), 1);
        assert_eq!(judge(&[list], &["lib/sum.js"]), Ok(true));
    }

    /// #459: the record of such a hit judges a hit again, kept as given
    /// or, when no record can hold the entry, as the truth path.
    #[test]
    fn a_prefixed_hit_is_recorded_and_judged_again() {
        let truth = truth(&["lib/sum.js"]);
        for (guess, upstream, kept) in [
            (" ./lib/sum.js (sum)", None, "lib/sum.js"),
            ("./lib/sum.js (sum)", None, "./lib/sum.js (sum)"),
            (
                " owner/repo/lib/sum.js (sum)",
                Some("owner/repo"),
                "lib/sum.js",
            ),
        ] {
            let guess = owned_paths(&[guess]);
            assert_eq!(judge_guess(&guess, &truth, upstream), Ok(true), "{guess:?}");
            let record = recorded_paths(&guess, &truth, upstream);
            assert_eq!(record, [kept], "{guess:?}");
            assert_eq!(
                judge_guess(&record, &truth, upstream),
                Ok(true),
                "{guess:?}"
            );
        }
    }

    /// #442: the truth path that opens an entry need not be the file the
    /// answer means: it can be a word of the note, or the end of a path
    /// cut by a character that is no path character. Such a hit only
    /// excludes the case (ADR-126 D1).
    #[test]
    fn a_first_path_hit_may_be_chance() {
        for (guess, held, runs) in [
            (
                "The build uses a.js, b.js, c.js, d.js, e.js, f.js",
                "build",
                7,
            ),
            ("src\\sum.js, a.js, b.js, c.js, d.js, e.js", "sum.js", 6),
        ] {
            assert_eq!(judge(&[guess], &[held]), Ok(true), "{guess:?}");
            assert_eq!(
                named_runs(guess, None, &BTreeSet::from([held])),
                runs,
                "{guess:?}"
            );
        }
    }

    /// #442: what the count does not read as a path does not take the
    /// first place either: names without `/` and `.`, and look-alikes.
    #[test]
    fn uncounted_names_and_look_alikes_before_a_truth_path_keep_it_first() {
        for guess in [
            "Makefile Dockerfile LICENSE Gemfile Rakefile Procfile lib/sum.js a.js b.js c.js d.js e.js",
            "a\u{2024}js b\u{2024}js c\u{2024}js d\u{2024}js e\u{2024}js f\u{2024}js lib/sum.js a.js b.js c.js d.js e.js",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        // A truth path that is such a name itself: any number of them is a
        // hit, with no path beside them or with the paths behind it.
        assert_eq!(
            judge(
                &["Dockerfile LICENSE Gemfile Rakefile Procfile Makefile"],
                &["Makefile"]
            ),
            Ok(true)
        );
        assert_eq!(
            judge(
                &["Dockerfile LICENSE Makefile a.js b.js c.js d.js e.js f.js"],
                &["Makefile"]
            ),
            Ok(true)
        );
        assert_eq!(
            judge(&["a.js b.js c.js d.js e.js Makefile"], &["Makefile"]),
            Err(GuessRefusal::TooMany { count: 6 })
        );
    }

    /// #442, gaps 1 and 3: a name without `/` and `.` and a look-alike of
    /// either add nothing to the count, so they never make a refusal; the
    /// answers that hold the truth beside them are hits. Counting them
    /// would refuse two of these answers.
    #[test]
    fn look_alikes_and_extensionless_names_only_exclude() {
        let makefile = "see the Makefile: lib/sum.js";
        let rest = ["lib/b.js", "lib/c.js", "lib/d.js", "lib/e.js"];
        let slashes = "\u{539F}\u{56E0}\u{306F}\u{8FFD}\u{52A0}\u{FF0F}\u{524A}\u{9664}\u{3001}\
             \u{5165}\u{529B}\u{FF0F}\u{51FA}\u{529B}\u{3001}\u{8AAD}\u{8FBC}\u{FF0F}\u{66F8}\u{8FBC}\u{3001}\
             \u{958B}\u{59CB}\u{FF0F}\u{7D42}\u{4E86}\u{3001}\u{6709}\u{52B9}\u{FF0F}\u{7121}\u{52B9}\
             \u{306E}\u{51E6}\u{7406}\u{3067}\u{3059}\u{FF08}lib/sum.js\u{FF09}";
        for guess in [
            &["lib/sum.js, Makefile, Dockerfile, LICENSE, Gemfile, Rakefile, Procfile"][..],
            &["lib/sum.js, a\u{2024}js, b\u{2024}js, c\u{2024}js, d\u{2024}js, e\u{2024}js"],
            &["lib/sum.js, x\u{2215}a, x\u{2215}b, x\u{2215}c, x\u{2215}d, x\u{2215}e"],
            &[makefile, rest[0], rest[1], rest[2], rest[3]],
            &[slashes],
        ] {
            assert_eq!(judge(guess, &["lib/sum.js"]), Ok(true), "{guess:?}");
        }
        // The last two as they would read if the name and the fullwidth
        // slash counted: six paths, the truth not first, a refusal.
        for guess in [
            &[
                &*makefile.replace("Makefile", "./Makefile"),
                rest[0],
                rest[1],
                rest[2],
                rest[3],
            ][..],
            &[&*slashes.replace('\u{FF0F}', "/")],
        ] {
            assert_eq!(
                judge(guess, &["lib/sum.js"]),
                Err(GuessRefusal::TooMany { count: 6 }),
                "{guess:?}"
            );
        }
    }

    /// #442: the record of a hit by the first path judges a hit again,
    /// also when the entry that made the hit is one no record can hold
    /// and the truth path stands in its place.
    #[test]
    fn a_first_path_hit_is_recorded_as_a_hit() {
        let truth = truth(&["lib/sum.js"]);
        for (guess, kept) in [
            (
                &[" lib/sum.js, a.js, b.js, c.js, d.js, e.js", "lib/../x.js"][..],
                &["lib/sum.js"][..],
            ),
            (
                &["lib/sum.js, a.js, b.js, c.js, d.js\n e.js", "x.js"],
                &["lib/sum.js", "x.js"],
            ),
            (
                &["lib/sum.js a.js b.js c.js d.js e/../f.js"],
                &["lib/sum.js"],
            ),
            // A path a record can hold is kept as given.
            (
                &["lib/sum.js, a.js, b.js, c.js, d.js, e.js", "x.js"],
                &["lib/sum.js, a.js, b.js, c.js, d.js, e.js", "x.js"],
            ),
        ] {
            let guess = owned_paths(guess);
            assert_eq!(judge_guess(&guess, &truth, None), Ok(true), "{guess:?}");
            let record = recorded_paths(&guess, &truth, None);
            assert_eq!(record, kept, "{guess:?}");
            assert_eq!(judge_guess(&record, &truth, None), Ok(true), "{guess:?}");
        }
    }

    #[test]
    fn named_runs_count_a_held_truth_path_as_one() {
        let truth = BTreeSet::from(["lib/sum.js", "a[b", "b]c", "Makefile"]);
        for path in [
            "lib/sum.js",
            "**lib/sum.js** and (lib/sum.js)",
            "a[b]c",
            "x a[b]c y",
            "lib/sum.jsx lib/sum.js",
            "Makefile a.js",
            "",
        ] {
            let held = held_ranges(path, None, &truth).count();
            assert!(
                named_runs(path, None, &truth) <= guess_path_runs(path) + held,
                "{path:?}"
            );
        }
        assert_eq!(
            named_runs("**lib/sum.js** and (lib/sum.js)", None, &truth),
            2
        );
        // Two held truth paths that overlap read as one path, and a held
        // truth path counts whether or not it holds a `/` or a `.`.
        assert_eq!(named_runs("x a[b]c y", None, &truth), 1);
        assert_eq!(named_runs("Makefile a.js", None, &truth), 2);
        assert_eq!(guess_path_runs("Makefile a.js"), 1);
        assert_eq!(named_runs("lib/sum.jsx lib/sum.js", None, &truth), 2);
        let route = "apps/web/pages/[user]/[type].tsx";
        assert_eq!(named_runs(route, None, &BTreeSet::from([route])), 1);
    }

    #[test]
    fn duplicate_guesses_are_kept() {
        assert_eq!(
            judge(&["lib/sum.js", "lib/sum.js"], &["lib/sum.js"]),
            Ok(true)
        );
        // Five copies of one miss and a sixth copy: the cap counts each.
        let six = ["a.js"; 6];
        assert_eq!(
            judge(&six, &["lib/sum.js"]),
            Err(GuessRefusal::TooMany { count: 6 })
        );
    }

    #[test]
    fn guess_paths_under_the_citation_rule() {
        for (guess, problem) in [
            ("././lib/x.js", CitationProblem::DotComponent),
            ("lib/./sum.js", CitationProblem::DotComponent),
            ("lib/../lib/sum.js", CitationProblem::ParentComponent),
            ("lib//sum.js", CitationProblem::EmptyComponent),
            ("lib/sum.js/", CitationProblem::EmptyComponent),
            ("//lib/x.js", CitationProblem::AbsolutePath),
            ("/./lib/x.js", CitationProblem::DotComponent),
            ("lib\\sum.js", CitationProblem::Backslash),
            ("lib/sum\0.js", CitationProblem::Nul),
            ("", CitationProblem::BlankPath),
            (" \u{200B} ", CitationProblem::BlankPath),
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js"]),
                path_refusal(0, GuessPathProblem::Rule(problem)),
                "{guess:?}"
            );
        }
    }

    #[test]
    fn guess_edge_blanks_and_controls_refused() {
        for guess in [
            " lib/x.js",
            "lib/x.js ",
            "\tlib/x.js",
            "lib/x.js\t",
            "\u{00A0}lib/x.js",
            "lib/x.js\u{00A0}",
            "\u{200B}lib/x.js",
            "lib/x.js\u{200B}",
            "\u{FEFF}lib/x.js",
            "lib/x.js\u{FEFF}",
            "lib/x.js\n",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js"]),
                path_refusal(0, GuessPathProblem::EdgeBlank),
                "{guess:?}"
            );
            // The same padding around the truth path holds it: a hit.
            let padded = guess.replace("lib/x.js", "lib/sum.js");
            assert_eq!(
                judge(&[padded.as_str()], &["lib/sum.js"]),
                Ok(true),
                "{padded:?}"
            );
        }
        for guess in [
            "lib/s\num.js",
            "lib/s\rum.js",
            "lib/s\u{0085}um.js",
            "lib/s\u{1B}um.js",
            "lib/s\u{7F}um.js",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js"]),
                path_refusal(0, GuessPathProblem::Control),
                "{guess:?}"
            );
        }
    }

    #[test]
    fn inner_space_matches() {
        assert_eq!(judge(&["lib/my file.js"], &["lib/my file.js"]), Ok(true));
        assert_eq!(judge(&["lib/my  file.js"], &["lib/my file.js"]), Ok(false));
    }

    #[test]
    fn look_alikes_and_case_are_misses() {
        // Cyrillic `\u{0441}` for `c`, fullwidth `\u{FF53}` for `s`, and an
        // ASCII case difference: each a miss (ADR-115, known limit).
        for guess in [
            "lib/\u{0441}art.js",
            "lib/\u{FF53}um.js",
            "lib/Sum.js",
            "LIB/sum.js",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js", "lib/cart.js"]),
                Ok(false),
                "{guess:?}"
            );
        }
    }

    #[test]
    fn written_forms_of_a_truth_path_are_hits() {
        for guess in [
            // Wrapping: quotes, backticks, apostrophes, a sentence's end.
            "`lib/sum.js`",
            "\"lib/sum.js\"",
            "'lib/sum.js'",
            "lib/sum.js.",
            "lib/sum.js,",
            "lib/sum.js:",
            "`lib/sum.js`.",
            "\"`lib/sum.js`\",",
            // Line references, also inside or outside the wrapping.
            "lib/sum.js:12",
            "lib/sum.js:12:3",
            "lib/sum.js:4-5",
            "lib/sum.js#L12",
            "lib/sum.js#L12-L14",
            "lib/sum.js#L4-5",
            "lib/sum.js (line 4)",
            "lib/sum.js (lines 4-5)",
            "`lib/sum.js`:4",
            "`lib/sum.js:4`",
            // A diff side, a forge URL, the repository's name.
            "a/lib/sum.js",
            "b/lib/sum.js",
            "`b/lib/sum.js:4`.",
            "github.com/owner/repo/blob/main/lib/sum.js",
            "https://github.com/owner/repo/blob/0123abc/lib/sum.js#L4-L5",
            "http://github.com/other/fork/tree/main/lib/sum.js",
            "gitlab.com/owner/repo/-/blob/main/lib/sum.js",
            "raw.githubusercontent.com/owner/repo/main/lib/sum.js",
            "owner/repo/lib/sum.js",
            "Owner/Repo/lib/sum.js",
            // Review run 2: `./`, from the root, diff headers, a query,
            // GitLab groups, a URL path without its host.
            "./lib/sum.js",
            "./lib/sum.js:4",
            "/lib/sum.js",
            "`./lib/sum.js`",
            "+++ b/lib/sum.js",
            "--- a/lib/sum.js",
            "diff --git a/lib/sum.js b/lib/sum.js",
            "diff --git a/lib/old.js b/lib/sum.js",
            "https://github.com/owner/repo/blob/main/lib/sum.js?plain=1",
            "https://github.com/owner/repo/blob/main/lib/sum.js?plain=1#L4-L5",
            "gitlab.com/group/sub/repo/-/blob/main/lib/sum.js",
            "group/sub/repo/-/blob/main/lib/sum.js",
            "owner/repo/blob/main/lib/sum.js",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
    }

    #[test]
    fn a_path_that_only_contains_a_truth_path_is_a_miss() {
        for guess in [
            "src/lib/sum.js",
            "xlib/sum.js",
            "lib/sum.js.bak",
            "lib/sum.jsx",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(false), "{guess}");
        }
        // Near the written forms, but none of them: plain equality.
        for guess in [
            "c/lib/sum.js",
            "other/lib/sum.js",
            "repo/lib/sum.js.bak",
            "github.com/owner/repo/commits/main/lib/sum.js",
            "github/owner/repo/blob/main/lib/sum.js",
            "github.com/owner/repo/blob/feature/x/lib/sum.js",
            "lib/sum.jsx:12",
            "lib/sum.js-L12",
            "lib/sum.js~",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(false), "{guess:?}");
        }
        // The repository's name alone in front is a folder of that name
        // (review run 2: Python's `<name>/` beside the root), so a miss
        // like any longer path; `owner/name` only for the case's upstream.
        assert_eq!(judge_in("repo/lib/sum.js", "owner/repo"), Ok(false));
        assert_eq!(
            judge_in("astropy/conftest.py", "astropy/astropy"),
            Ok(false)
        );
        assert_eq!(judge_in("owner/repo/lib/sum.js", "owner/other"), Ok(false));
    }

    #[test]
    fn a_truth_path_in_an_unread_form_is_a_hit() {
        // No path character on either side: a form the rule does not
        // read, which may name the file, so a hit (review run 2).
        for guess in [
            "**lib/sum.js**",
            "lib/sum.js (sum)",
            "lib/sum.js#12",
            "lib/sum.js:x",
            "lib/sum.js#L",
            "lib/sum.js,lib/cart.js",
            "(lib/sum.js)",
            "lib/sum.js!",
            "lib/sum.js L4",
        ] {
            assert_eq!(
                judge(&["lib/other.js", guess], &["lib/sum.js"]),
                Ok(true),
                "{guess:?}"
            );
        }
    }

    #[test]
    fn qa_more_written_forms_and_path_characters() {
        for guess in [
            "lib/sum.js;",
            "https://github.com/owner/repo/raw/main/lib/sum.js",
            "github.com/owner/repo/blame/main/lib/sum.js",
        ] {
            assert_eq!(judge_in(guess, "owner/repo"), Ok(true), "{guess:?}");
        }
        for guess in ["lib/sum.js_old", "lib/sum.js+x", "lib/sum.js@2"] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(false), "{guess:?}");
        }
        // A later occurrence of the truth path, the first one inside a name.
        assert_eq!(
            judge(&["lib/sum.jsx lib/sum.js"], &["lib/sum.js"]),
            Ok(true)
        );
        assert_eq!(
            judge(&["lib/sum.jsx lib/sum.jsy"], &["lib/sum.js"]),
            Ok(false)
        );
        // Each of two unread forms is a hit.
        assert_eq!(
            judge(&["**lib/sum.js**", "(lib/sum.js)"], &["lib/sum.js"]),
            Ok(true)
        );
    }

    #[test]
    fn a_truth_path_that_looks_like_a_written_form() {
        // A truth path that itself ends in `:12`, guessed exactly or with
        // one more reference: a hit.
        assert_eq!(judge(&["lib/sum.js:12"], &["lib/sum.js:12"]), Ok(true));
        assert_eq!(judge(&["lib/sum.js:12:3"], &["lib/sum.js:12"]), Ok(true));
        // A truth path under a top folder `a`: equal, a hit; a diff side
        // in front of it, a hit too.
        assert_eq!(judge(&["a/x.js"], &["a/x.js"]), Ok(true));
        assert_eq!(judge(&["b/a/x.js"], &["a/x.js"]), Ok(true));
        // A truth path ending in `.`: equal, a hit.
        assert_eq!(judge(&["lib/v1."], &["lib/v1."]), Ok(true));
    }

    #[test]
    fn a_url_is_held_to_the_path_rule_after_its_scheme() {
        assert_eq!(
            judge(&["https:///lib/sum.js"], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::AbsolutePath))
        );
        assert_eq!(
            judge(&["https://github.com//lib/sum.js"], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::EmptyComponent))
        );
        assert_eq!(
            judge(&["ftp://github.com/lib/sum.js"], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::EmptyComponent))
        );
    }

    #[test]
    fn no_truth_gives_misses() {
        assert_eq!(judge_guess(&owned_paths(&["a.js"]), &[], None), Ok(false));
        assert_eq!(judge_guess(&[], &[], None), Err(GuessRefusal::NoPaths));
    }

    // QA round 3: pins for forms the round-2 tests left unchecked.
    #[test]
    fn qa_diff_urls_and_names_beyond_the_listed_forms() {
        // Either side of a `diff --git` line, cut at its first space.
        assert_eq!(
            judge_in("diff --git a/lib/sum.js b/lib/other.js", "owner/repo"),
            Ok(true)
        );
        assert_eq!(
            judge_in("diff --git a/lib/sum.js b/lib/other file.js", "owner/repo"),
            Ok(true)
        );
        // A fragment that is no line reference is left out of a URL path.
        assert_eq!(
            judge_in(
                "https://github.com/owner/repo/blob/main/lib/sum.js#readme",
                "owner/repo"
            ),
            Ok(true)
        );
        // GitLab's first `/-/` ends the project, a later one is in the path.
        assert_eq!(
            judge(
                &["gitlab.com/group/repo/-/blob/main/lib/-/sum.js"],
                &["lib/-/sum.js"]
            ),
            Ok(true)
        );
        // A URL that runs out of components names no path, a bare ref
        // being no file; `/-/` straight after the host has no project.
        for guess in [
            "github.com/owner/repo/blob/main",
            "raw.githubusercontent.com/owner/repo/main",
        ] {
            assert_eq!(judge(&[guess], &["main"]), Ok(false), "{guess}");
        }
        assert_eq!(
            judge_in("gitlab.com/-/blob/main/lib/sum.js", "owner/repo"),
            Ok(false)
        );
        // The upstream name is a whole leading component, at the start.
        assert_eq!(judge_in("owner/repolib/sum.js", "owner/repo"), Ok(false));
        assert_eq!(
            judge_guess(&owned_paths(&["xyz/a/b"]), &truth(&["a/b"]), Some("a/b")),
            Ok(false)
        );
    }

    #[test]
    fn qa_recorded_paths_keep_the_name_of_a_refused_hit() {
        // Refused for its length, still naming the truth once its
        // trailing dots are left out (the dots are path characters, so
        // holding the path does not name it), and with the upstream
        // through its prefix.
        let dots = ".".repeat(MAX_GUESSED_PATH_BYTES);
        let plain = alloc::format!("lib/sum.js{dots}");
        let named = alloc::format!("owner/repo/lib/sum.js{dots}");
        let keep = |guess: &str, upstream: Option<&str>| {
            recorded_paths(&owned_paths(&[guess]), &truth(&["lib/sum.js"]), upstream)
        };
        assert_eq!(keep(&plain, None), ["lib/sum.js"]);
        assert_eq!(keep(&named, Some("owner/repo")), ["lib/sum.js"]);
        assert_eq!(keep(&named, None), Vec::<String>::new());
    }

    #[test]
    fn qa_recorded_paths_name_the_first_truth_path_it_holds() {
        // Two truth paths in a refused path: the first in path order. One
        // of them: that one, whatever its place in the truth.
        let keep = |guess: &str| {
            recorded_paths(
                &owned_paths(&[guess]),
                &truth(&["lib/b.js", "lib/a.js", "lib/b.js"]),
                None,
            )
        };
        assert_eq!(keep(" lib/b.js lib/a.js"), ["lib/a.js"]);
        assert_eq!(keep(" lib/b.js"), ["lib/b.js"]);
        assert_eq!(keep(" lib/a.js"), ["lib/a.js"]);
    }
}
