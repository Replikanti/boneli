//! The citation rule (ADR-065, D3): every `path:line@sha` citation of a
//! root-cause analysis checked against the base tree.
//!
//! - `Unverifiable`: the domain's precheck refuses the citation
//!   (`gate::citation_problem`: the path rule, line 0, a blank quote, a SHA
//!   other than the base; applied again here, not trusted), `Git::read`
//!   gives no file (absent, a directory, a symlink, a gitlink, a path
//!   through a linked directory), or the start line is past the end.
//! - `Mismatch`: the start line exists and the text differs, a quote that
//!   runs past the end of the file included.
//! - `Verified` otherwise.
//!
//! Lines split on `\n` only, with one trailing `\r` removed per line on
//! both sides; a text that ends in `\n` loses exactly one empty last
//! element, so `a\n` is one line and `\n` is one empty line. Each line is
//! compared byte for byte after ASCII space and tab are trimmed at both
//! ends. Nothing else is normalized: a no-break space, an ideographic
//! space, a look-alike letter or a zero-width character is a mismatch.

use std::collections::BTreeMap;

use boneli_app::{CheckoutId, Git, JobFailure, RelativePath};
use boneli_domain::gate::citation_problem;
use boneli_domain::{Citation, CitationStatus, CommitSha};

use crate::git_failure;

/// The lines of a text under the rule above.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    if text.ends_with(b"\n") {
        lines.pop();
    }
    for line in &mut lines {
        if let Some(rest) = line.strip_suffix(b"\r") {
            *line = rest;
        }
    }
    lines
}

/// A line without ASCII space and tab at either end.
fn trimmed(line: &[u8]) -> &[u8] {
    let pad = |b: &u8| *b == b' ' || *b == b'\t';
    let start = line.iter().position(|b| !pad(b)).unwrap_or(line.len());
    let end = line.iter().rposition(|b| !pad(b)).map_or(start, |i| i + 1);
    &line[start..end]
}

/// The status of a quote at a 1-based line of a file.
fn judge(file: &[u8], line: u32, quote: &str) -> CitationStatus {
    let file = lines(file);
    let quote = lines(quote.as_bytes());
    let start = u64::from(line);
    let total = u64::try_from(file.len()).unwrap_or(u64::MAX);
    if start == 0 || start > total {
        return CitationStatus::Unverifiable;
    }
    // n + k - 1 <= L, in u64: n <= u32::MAX and k <= the quote's bytes + 1.
    let count = u64::try_from(quote.len()).unwrap_or(u64::MAX);
    if start.saturating_add(count).saturating_sub(1) > total {
        return CitationStatus::Mismatch;
    }
    // `start - 1 < total <= usize::MAX`, so the index fits.
    let first = usize::try_from(start - 1).unwrap_or(usize::MAX);
    let same = file
        .iter()
        .skip(first)
        .zip(&quote)
        .all(|(have, want)| trimmed(have) == trimmed(want));
    if same {
        CitationStatus::Verified
    } else {
        CitationStatus::Mismatch
    }
}

/// One status per citation, in citation order; each distinct path read
/// once, in the order of its first citation that needs it.
pub(crate) fn verify<G: Git + ?Sized>(
    git: &G,
    checkout: &CheckoutId,
    base: &CommitSha,
    citations: &[Citation],
) -> Result<Vec<CitationStatus>, JobFailure> {
    let mut files: BTreeMap<RelativePath, Option<Vec<u8>>> = BTreeMap::new();
    let mut statuses = Vec::with_capacity(citations.len());
    for citation in citations {
        if citation_problem(citation, base).is_some() {
            statuses.push(CitationStatus::Unverifiable);
            continue;
        }
        let Ok(path) = RelativePath::parse(&citation.path) else {
            statuses.push(CitationStatus::Unverifiable);
            continue;
        };
        if !files.contains_key(&path) {
            let content = git
                .read(checkout, &path)
                .map_err(|e| git_failure("read", &e))?;
            files.insert(path.clone(), content);
        }
        let status = match files.get(&path) {
            Some(Some(content)) => judge(content, citation.line, &citation.quote),
            _ => CitationStatus::Unverifiable,
        };
        statuses.push(status);
    }
    Ok(statuses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_split_and_trim() {
        assert!(lines(b"").is_empty());
        assert_eq!(lines(b"a"), vec![&b"a"[..]]);
        assert_eq!(lines(b"a\n"), vec![&b"a"[..]]);
        assert_eq!(lines(b"a\r\nb"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(lines(b"\n"), vec![&b""[..]]);
        assert_eq!(lines(b"x\n\n"), vec![&b"x"[..], &b""[..]]);
        assert_eq!(lines(b"a\r\r\n"), vec![&b"a\r"[..]]);
        assert_eq!(trimmed(b" \t a b \t"), b"a b");
        assert_eq!(trimmed(b" \t "), b"");
        assert_eq!(trimmed(b""), b"");
    }
}
