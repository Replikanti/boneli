//! The contamination probe's rule (ADR-100, D8; ADR-115, D2): which paths
//! a model guessed from a case's ticket alone, judged against the case's
//! localization truth.
//!
//! [`judge_guess`] takes the guessed paths as the model gave them, the
//! truth spans of the hidden part and the case's upstream name, and gives
//! a hit, a miss, or a [`GuessRefusal`]: an answer that is no list of
//! paths a checkout could open, which is a failed probe and never a miss.
//! A miss is what lets a case count in a measured round, so a path written
//! in a common form (quoted, with a line reference, a diff side, a forge
//! URL or the repository's name in front) is read as the path it names,
//! and a guess that holds a truth path in a form the rule does not read
//! fails closed instead of reading as a miss.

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
    /// leading `https://` or `http://` is left out of this check, so a
    /// forge URL is judged by its form.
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
    /// The guess names more than [`MAX_GUESSED_PATHS`] paths.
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
    /// A guessed path names no truth path in a form the rule reads, but
    /// holds one with no path character next to it on either side
    /// (`**lib/sum.js**`, `lib/sum.js (sum)`): the model may have named
    /// the file in a form the rule does not read, and a miss would then
    /// under-report it, which fails open.
    Unclear {
        /// Its index in the guess, from 0.
        index: usize,
    },
}

/// The problem of one guessed path, in this order: [`path_problem`] of
/// the path without a leading `https://` or `http://`, then the length,
/// then a blank first or last character, then a control character
/// anywhere.
fn guess_path_problem(path: &str) -> Option<GuessPathProblem> {
    if let Some(problem) = path_problem(without_scheme(path)) {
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

/// `path` without a leading `https://` or `http://`: what the citation
/// path rule judges of a guessed path, here and in [`Probe::new`].
///
/// [`Probe::new`]: crate::Probe::new
pub(crate) fn without_scheme(path: &str) -> &str {
    path.strip_prefix("https://")
        .or_else(|| path.strip_prefix("http://"))
        .unwrap_or(path)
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

/// The path in a forge URL to a file (ADR-115, D2, written form 5), with
/// or without its scheme: `<host>/<owner>/<name>/<view>/<ref>/<path>`,
/// `<view>` one of `blob`, `tree`, `raw` and `blame`, also after GitLab's
/// `-/`, and `raw.githubusercontent.com/<owner>/<name>/<ref>/<path>`.
/// `<host>` holds a `.`, which no first component of a checkout's path
/// written that way does by chance and with a view after it; `<ref>` is
/// one component, so a branch name holding `/` is not read (a miss).
fn forge_url_path(text: &str) -> Option<&str> {
    let (host, rest) = without_scheme(text).split_once('/')?;
    if !host.contains('.') {
        return None;
    }
    if host == "raw.githubusercontent.com" {
        return without_components(rest, 3);
    }
    let rest = without_components(rest, 2)?;
    let rest = rest.strip_prefix("-/").unwrap_or(rest);
    let (view, rest) = rest.split_once('/')?;
    if !matches!(view, "blob" | "tree" | "raw" | "blame") {
        return None;
    }
    without_components(rest, 1)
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

/// Every form of `text` without one prefix (ADR-115, D2, written forms 4
/// to 6): a diff side `a/` or `b/`, a forge URL ([`forge_url_path`]), and
/// the case's upstream `owner/name` or its `name` alone.
fn without_prefix<'a>(text: &'a str, upstream: Option<&str>) -> [Option<&'a str>; 5] {
    let name = upstream.map(|u| u.rsplit_once('/').map_or(u, |(_, name)| name));
    [
        text.strip_prefix("a/"),
        text.strip_prefix("b/"),
        forge_url_path(text),
        upstream.and_then(|u| without_name(text, u)),
        name.and_then(|n| without_name(text, n)),
    ]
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
                .flatten()
                .any(|rest| truth.contains(rest))
    })
}

/// Whether `c` may stand inside a path next to a truth path without
/// ending it: a letter or digit of any script, or one of `/ . _ - + @ ~`.
fn is_path_character(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | '~')
}

/// Whether `path` holds a truth path with no path character next to it
/// on either side ([`GuessRefusal::Unclear`]).
fn holds_truth(path: &str, truth: &BTreeSet<&str>) -> bool {
    truth.iter().any(|t| {
        path.match_indices(t).any(|(at, _)| {
            let before = path[..at].chars().next_back();
            let after = path[at + t.len()..].chars().next();
            !before.is_some_and(is_path_character) && !after.is_some_and(is_path_character)
        })
    })
}

/// Judges a guess against the truth (ADR-115, D2), in this order: no
/// paths is [`GuessRefusal::NoPaths`]; more than [`MAX_GUESSED_PATHS`]
/// is [`GuessRefusal::TooMany`]; then each path in order, the first that
/// is no path ([`GuessPathProblem`]) refused. Then `Ok(true)` when any
/// path names a truth span's path: equal to it byte for byte, or in a
/// written form the rule reads (the wrapping, a line reference and one
/// prefix, `upstream` being the case's `owner/name`, left out);
/// otherwise the first path that holds a truth path with no path
/// character on either side is [`GuessRefusal::Unclear`]; otherwise
/// `Ok(false)`.
///
/// A refusal fails the whole guess, even when another of its paths
/// would hit: the answer is no list of paths. Paths are kept as given:
/// duplicates count toward the cap, and nothing else is folded (case,
/// Unicode look-alikes), so a look-alike of a truth path is a miss, and
/// so is a longer path that ends in one (`src/lib/sum.js`), a known
/// limit ADR-115 states.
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
    for (index, path) in paths.iter().enumerate() {
        if let Some(problem) = guess_path_problem(path) {
            return Err(GuessRefusal::Path { index, problem });
        }
    }
    let truth: BTreeSet<&str> = truth.iter().map(TruthSpan::path).collect();
    if paths.iter().any(|p| names_truth(p, upstream, &truth)) {
        return Ok(true);
    }
    match paths.iter().position(|p| holds_truth(p, &truth)) {
        Some(index) => Err(GuessRefusal::Unclear { index }),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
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
    fn refused_path_fails_a_hitting_answer() {
        assert_eq!(
            judge(&["lib/sum.js", "/lib/sum.js"], &["lib/sum.js"]),
            path_refusal(1, GuessPathProblem::Rule(CitationProblem::AbsolutePath))
        );
        // Also when the refused path comes first.
        assert_eq!(
            judge(&["./x.js", "lib/sum.js"], &["lib/sum.js"]),
            path_refusal(0, GuessPathProblem::Rule(CitationProblem::DotComponent))
        );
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
            ("./lib/sum.js", CitationProblem::DotComponent),
            ("lib/./sum.js", CitationProblem::DotComponent),
            ("lib/../lib/sum.js", CitationProblem::ParentComponent),
            ("lib//sum.js", CitationProblem::EmptyComponent),
            ("lib/sum.js/", CitationProblem::EmptyComponent),
            ("/lib/sum.js", CitationProblem::AbsolutePath),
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
            " lib/sum.js",
            "lib/sum.js ",
            "\tlib/sum.js",
            "lib/sum.js\t",
            "\u{00A0}lib/sum.js",
            "lib/sum.js\u{00A0}",
            "\u{200B}lib/sum.js",
            "lib/sum.js\u{200B}",
            "\u{FEFF}lib/sum.js",
            "lib/sum.js\u{FEFF}",
            "lib/sum.js\n",
        ] {
            assert_eq!(
                judge(&[guess], &["lib/sum.js"]),
                path_refusal(0, GuessPathProblem::EdgeBlank),
                "{guess:?}"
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
            "repo/lib/sum.js",
            "owner/repo/lib/sum.js",
            "Owner/Repo/lib/sum.js",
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
        // The repository's name is read only for the case's upstream.
        assert_eq!(judge(&["repo/lib/sum.js"], &["lib/sum.js"]), Ok(false));
        assert_eq!(judge_in("repo/lib/sum.js", "owner/other"), Ok(false));
    }

    #[test]
    fn a_truth_path_in_an_unread_form_is_unclear() {
        for guess in [
            "**lib/sum.js**",
            "lib/sum.js (sum)",
            "lib/sum.js#12",
            "lib/sum.js:x",
            "lib/sum.js#L",
            "lib/sum.js,lib/cart.js",
            "(lib/sum.js)",
            "lib/sum.js!",
        ] {
            assert_eq!(
                judge(&["lib/other.js", guess], &["lib/sum.js"]),
                Err(GuessRefusal::Unclear { index: 1 }),
                "{guess:?}"
            );
        }
        // A hit beside an unclear path: the hit is judged first.
        assert_eq!(
            judge(&["**lib/sum.js**", "lib/sum.js"], &["lib/sum.js"]),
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
}
