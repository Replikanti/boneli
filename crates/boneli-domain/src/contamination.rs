//! The contamination probe's rule (ADR-100, D8; ADR-115, D2): which paths
//! a model guessed from a case's ticket alone, judged against the case's
//! localization truth.
//!
//! [`judge_guess`] takes the guessed paths as the model gave them and the
//! truth spans of the hidden part, and gives a hit, a miss, or a
//! [`GuessRefusal`]: an answer that is no list of paths a checkout could
//! open, which is a failed probe and never a miss. A miss is what lets a
//! case count in a measured round, so an answer the rule cannot judge
//! byte for byte fails closed instead of reading as one.

use alloc::string::String;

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
    /// absolute, a backslash, a NUL, an empty, `.` or `..` component.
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
    /// A guessed path is a truth path with a line suffix (`:12`, `:12:3`,
    /// `#L12`, `#L12-L14`): the model named the file, so byte equality
    /// would under-report it as a miss, which fails open.
    LineSuffix {
        /// Its index in the guess, from 0.
        index: usize,
    },
}

/// The problem of one guessed path, in this order: [`path_problem`], then
/// the length, then a blank first or last character, then a control
/// character anywhere.
fn guess_path_problem(path: &str) -> Option<GuessPathProblem> {
    if let Some(problem) = path_problem(path) {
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

/// `text` without a trailing run of one or more ASCII digits, or `None`
/// when it does not end in one.
fn without_digits(text: &str) -> Option<&str> {
    let kept = text.trim_end_matches(|c: char| c.is_ascii_digit());
    (kept.len() < text.len()).then_some(kept)
}

/// Every form of `path` without one line suffix the forms of
/// [`GuessRefusal::LineSuffix`] name: `:<digits>`, `:<digits>:<digits>`,
/// `#L<digits>` and `#L<digits>-L<digits>`. A path may have more than one
/// such form (`a:1:2` is `a:1` with `:2` and `a` with `:1:2`); all are
/// given, so a truth path equal to any of them is found.
fn without_line_suffix(path: &str) -> [Option<&str>; 4] {
    // `:<digits>`.
    let colon = without_digits(path).and_then(|rest| rest.strip_suffix(':'));
    // `:<digits>:<digits>`.
    let two = colon
        .and_then(without_digits)
        .and_then(|rest| rest.strip_suffix(':'));
    // `#L<digits>`.
    let line = without_digits(path).and_then(|rest| rest.strip_suffix("#L"));
    // `#L<digits>-L<digits>`.
    let range = without_digits(path)
        .and_then(|rest| rest.strip_suffix("-L"))
        .and_then(without_digits)
        .and_then(|rest| rest.strip_suffix("#L"));
    [colon, two, line, range]
}

/// Judges a guess against the truth (ADR-115, D2), in this order: no
/// paths is [`GuessRefusal::NoPaths`]; more than [`MAX_GUESSED_PATHS`]
/// is [`GuessRefusal::TooMany`]; then each path in order, the first that
/// is no path ([`GuessPathProblem`]) refused. Then `Ok(true)` when any
/// path equals a truth span's path byte for byte; otherwise the first
/// path that is a truth path with a line suffix is
/// [`GuessRefusal::LineSuffix`]; otherwise `Ok(false)`.
///
/// A refusal fails the whole guess, even when another of its paths
/// would hit: the answer is no list of paths. Paths are kept as given:
/// duplicates count toward the cap, and nothing is folded (case, Unicode
/// look-alikes), so a look-alike of a truth path is a miss, a known limit
/// ADR-115 states.
pub fn judge_guess(paths: &[String], truth: &[TruthSpan]) -> Result<bool, GuessRefusal> {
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
    let is_truth = |p: &str| truth.iter().any(|span| span.path() == p);
    if paths.iter().any(|p| is_truth(p)) {
        return Ok(true);
    }
    let suffixed = paths
        .iter()
        .position(|p| without_line_suffix(p).into_iter().flatten().any(is_truth));
    match suffixed {
        Some(index) => Err(GuessRefusal::LineSuffix { index }),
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
        judge_guess(&owned_paths(guess), &truth(truth_paths))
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
    fn line_suffix_of_a_truth_path_is_refused() {
        for guess in [
            "lib/sum.js:12",
            "lib/sum.js:12:3",
            "lib/sum.js#L12",
            "lib/sum.js#L12-L14",
        ] {
            assert_eq!(
                judge(&["lib/other.js", guess], &["lib/sum.js"]),
                Err(GuessRefusal::LineSuffix { index: 1 }),
                "{guess:?}"
            );
        }
        // No digits, or a suffix of another path: a miss.
        for guess in [
            "lib/sum.js:x",
            "lib/sum.js:",
            "lib/sum.js#L",
            "lib/sum.js#12",
            "lib/sum.js#L12-14",
            "lib/sum.jsx:12",
        ] {
            assert_eq!(judge(&[guess], &["lib/sum.js"]), Ok(false), "{guess:?}");
        }
        // A truth path that itself ends in `:12`, guessed exactly: a hit.
        assert_eq!(judge(&["lib/sum.js:12"], &["lib/sum.js:12"]), Ok(true));
        // A suffix of a truth path that holds one: refused.
        assert_eq!(
            judge(&["lib/sum.js:12:3"], &["lib/sum.js:12"]),
            Err(GuessRefusal::LineSuffix { index: 0 })
        );
        // A hit beside a suffixed path: the hit is judged first.
        assert_eq!(
            judge(&["lib/sum.js:12", "lib/sum.js"], &["lib/sum.js"]),
            Ok(true)
        );
    }

    #[test]
    fn no_truth_gives_misses() {
        assert_eq!(judge_guess(&owned_paths(&["a.js"]), &[]), Ok(false));
        assert_eq!(judge_guess(&[], &[]), Err(GuessRefusal::NoPaths));
    }
}
