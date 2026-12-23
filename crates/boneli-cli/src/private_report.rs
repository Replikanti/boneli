//! The private report of a benchmark command (ADR-100, D11; ADR-119): which
//! case each ordinal of the terminal lines is, how it ended and every
//! failure text, for the operator alone. A new file `build-<n>.txt` of mode
//! 0600 in the out directory, which lies in no clone of this project
//! ([`crate::case_dirs`]). No error of this module holds a path.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use boneli_app::{BuildCaseError, BuildOutcome};
use boneli_domain::CaseId;

use crate::bench_lines::Ended;

/// `build-<n>.txt` in `out`, `n` one above the highest there.
pub fn next_report(out: &Path) -> Result<PathBuf, ErrorKind> {
    let mut highest = 0_u32;
    for entry in fs::read_dir(out).map_err(|e| e.kind())? {
        let name = entry.map_err(|e| e.kind())?.file_name();
        let number = name
            .to_str()
            .and_then(|n| n.strip_prefix("build-"))
            .and_then(|n| n.strip_suffix(".txt"))
            .and_then(|n| n.parse::<u32>().ok());
        highest = highest.max(number.unwrap_or(0));
    }
    let next = highest.checked_add(1).ok_or(ErrorKind::AlreadyExists)?;
    Ok(out.join(format!("build-{next}.txt")))
}

/// The private report's text of one case: its ordinal and id, then its
/// end and, for a failure, the error's text and its withheld detail.
pub fn report_lines(
    k: usize,
    id: &CaseId,
    result: &Result<BuildOutcome, BuildCaseError>,
) -> Vec<String> {
    let mut lines = vec![format!("case {k}: {}", id.as_str())];
    match result {
        Ok(_) => lines.push(format!("case {k}: {}", Ended::of(result))),
        Err(e) => {
            lines.push(format!("case {k}: {}: {e}", Ended::of(result)));
            let detail = match e {
                BuildCaseError::Leak(w) => format!("{:?}", w.get()),
                BuildCaseError::Git { error, .. } => format!("{:?}", error.get()),
                BuildCaseError::Rig { detail, .. } => detail.get().clone(),
                BuildCaseError::Verifier { failure, .. } => format!("{:?}", failure.get()),
                other => format!("{other:?}"),
            };
            lines.push(format!("case {k}: detail: {detail}"));
        }
    }
    lines
}

/// `text` as one line a terminal shows and does not act on: every control
/// character, line and paragraph separator and bidirectional mark as its
/// `\u{..}` escape. A failure text holds what a workload printed.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || crate::log::acts_on_a_terminal(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Writes the private report, a new file of mode 0600, each of `lines` as
/// [`one_line`].
pub fn write_report(path: &Path, lines: &[String]) -> Result<(), ErrorKind> {
    let mut text = String::new();
    for line in lines {
        text.push_str(&one_line(line));
        text.push('\n');
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_data()
        })
        .map_err(|e| e.kind())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use crate::work::tests::Scratch;

    /// By number and not by text; what is no report's name does not count;
    /// a report is new and the user's alone.
    #[test]
    fn report_is_numbered_new_and_private() {
        let scratch = Scratch::new();
        let out = scratch.path();
        assert_eq!(next_report(out), Ok(out.join("build-1.txt")));
        for name in [
            "build-9.txt",
            "build-10.txt",
            "build-x.txt",
            "build-99",
            "build--5.txt",
            "build-4294967296.txt",
            "round-77.txt",
            "lock",
        ] {
            fs::write(out.join(name), b"").expect("a file");
        }
        let next = next_report(out).expect("a name");
        assert_eq!(next, out.join("build-11.txt"));
        let lines = [String::from("case 1: a"), String::from("case 1: built")];
        assert_eq!(write_report(&next, &lines), Ok(()));
        assert_eq!(
            fs::read_to_string(&next).expect("read"),
            "case 1: a\ncase 1: built\n"
        );
        let mode = fs::metadata(&next).expect("stat").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(write_report(&next, &lines), Err(ErrorKind::AlreadyExists));
        // No number is left: an error, never a wrap to an older name.
        fs::write(out.join("build-4294967295.txt"), b"").expect("a file");
        assert_eq!(next_report(out), Err(ErrorKind::AlreadyExists));
        assert_eq!(next_report(&out.join("gone")), Err(ErrorKind::NotFound));
    }

    /// What a workload printed stays on its line and reaches no terminal
    /// as a control sequence.
    #[test]
    fn private_file_escapes_failure_text() {
        let scratch = Scratch::new();
        let path = scratch.path().join("build-1.txt");
        let detail = "npm failed\ncase 2: built\r\u{1b}[2J\u{9b}31m\u{202e}x\u{2028}\u{7f}é \\n\t";
        assert_eq!(write_report(&path, &[format!("case 1: {detail}")]), Ok(()));
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "case 1: npm failed\\u{a}case 2: built\\u{d}\\u{1b}[2J\\u{9b}31m\\u{202e}x\\u{2028}\
             \\u{7f}é \\n\\u{9}\n"
        );
    }
}
