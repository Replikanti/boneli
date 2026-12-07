//! The key of a member of a table under construction (ADR-011, D5 and
//! D11). Every comparison of two keys, in a table's scan and in its B-tree
//! index alike, goes through `Key`, whose string no other module can reach;
//! under `cfg(test)` each comparison is counted on its thread, which is
//! what the scale tests bound (`scale.rs`).

use std::borrow::Cow;
use std::cmp::Ordering;

/// A key segment without its offset: borrowed from the input when it has no
/// escapes, owned otherwise. Compares as its string, byte by byte.
#[derive(Clone)]
pub(crate) struct Key<'a>(Cow<'a, str>);

impl<'a> Key<'a> {
    pub(crate) fn new(key: Cow<'a, str>) -> Key<'a> {
        Key(key)
    }

    /// A key to look up `key` with.
    pub(crate) fn borrowed(key: &'a str) -> Key<'a> {
        Key(Cow::Borrowed(key))
    }

    /// The key of the finished table.
    pub(crate) fn into_owned(self) -> String {
        self.0.into_owned()
    }
}

impl PartialEq for Key<'_> {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(test)]
        count::bump();
        self.0 == other.0
    }
}

impl Eq for Key<'_> {}

impl PartialOrd for Key<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        #[cfg(test)]
        count::bump();
        self.0.cmp(&other.0)
    }
}

/// The key comparisons made on this thread (tests only).
#[cfg(test)]
pub(crate) mod count {
    use std::cell::Cell;

    thread_local! {
        static COMPARISONS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn bump() {
        COMPARISONS.with(|c| c.set(c.get() + 1));
    }

    /// The comparisons since the last `take` on this thread; the count
    /// starts again from zero.
    pub(crate) fn take() -> usize {
        COMPARISONS.with(|c| c.replace(0))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::cmp::Ordering;

    use super::{Key, count};
    use crate::{ErrorKind, Limits, MAX_DEPTH, parse};

    fn parse_counted(input: &str) -> (Result<usize, ErrorKind>, usize) {
        let limits = Limits::new(1 << 16, MAX_DEPTH).expect("valid limits");
        count::take();
        let parsed = parse(input.as_bytes(), &limits);
        let counted = count::take();
        (parsed.map(|t| t.len()).map_err(|e| e.kind()), counted)
    }

    /// A key borrowed from the input and one an escape made owned are equal
    /// when their text is, and the comparison counts once.
    #[test]
    fn key_equality_ignores_cow_variant() {
        count::take();
        let owned = Key::new(Cow::Owned(String::from("ab")));
        assert!(owned == Key::borrowed("ab"));
        assert!(Key::borrowed("ab") == owned);
        assert!(owned != Key::borrowed("ac"));
        assert_eq!(count::take(), 3);
        // `"ab"` is owned after its escape, `ab` borrows the input.
        assert_eq!(
            parse_counted("\"a\\u0062\" = 1\nab = 2\n"),
            (Err(ErrorKind::DuplicateKey), 1)
        );
        assert_eq!(
            parse_counted("ab = 1\n\"a\\u0062\" = 2\n"),
            (Err(ErrorKind::DuplicateKey), 1)
        );
    }

    /// `Key` orders as `str` does (bytes, so code points), and every
    /// comparison, whichever operator made it, counts exactly once.
    #[test]
    fn key_ordering_matches_str_and_counts_once() {
        let keys = [
            "",
            "a",
            "A",
            "a.b",
            "ab",
            "b",
            "k10",
            "k9",
            "\u{200b}a",
            "a\u{200b}",
            "é",
            "e\u{301}",
            "а",
            "\u{10ffff}",
            "\u{ffff}",
        ];
        count::take();
        for a in keys {
            for b in keys {
                let (x, y) = (Key::borrowed(a), Key::new(Cow::Owned(b.to_owned())));
                assert_eq!(x.cmp(&y), a.cmp(b), "{a:?} cmp {b:?}");
                assert_eq!(count::take(), 1);
                assert_eq!(x.partial_cmp(&y), Some(a.cmp(b)));
                assert_eq!(count::take(), 1);
                assert_eq!(x < y, a.cmp(b) == Ordering::Less);
                assert_eq!(count::take(), 1);
                assert_eq!(x == y, a == b);
                assert_eq!(count::take(), 1);
            }
        }
        assert_eq!(Key::borrowed("é").into_owned(), "é");
        assert_eq!(count::take(), 0);
    }

    /// The parse of a table counts its comparisons: none for the first
    /// key, one for the second, and a duplicate is found through one.
    #[test]
    fn key_comparisons_are_counted() {
        assert_eq!(parse_counted(""), (Ok(0), 0));
        assert_eq!(parse_counted("a = 1\n"), (Ok(1), 0));
        assert_eq!(parse_counted("a = 1\nb = 2\n"), (Ok(2), 1));
        assert_eq!(
            parse_counted("a = 1\na = 2\n"),
            (Err(ErrorKind::DuplicateKey), 1)
        );
    }
}
