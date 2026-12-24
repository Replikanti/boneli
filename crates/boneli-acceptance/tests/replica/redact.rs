//! The redacted output of a replica's acceptance (#205, ADR-077 D7): what
//! `replica::twenty` prints and fails with, on a public CI log, holds no
//! failure text and nothing of a file marked `@license Enterprise` but
//! counts.
//!
//! [`Out`] is the one way `driver.rs` and `twenty.rs` print and fail. In
//! plain mode (Cal.diy, Documenso) it prints what it is given. In redacted
//! mode it passes every text through [`Out::screen`], which replaces a
//! text that names a marked file, in any form jest writes it, or a marked
//! case's name, by `<withheld: ...>`; and the driver above it prints no
//! command output of a `Verify` pod (R1), only the kind of an adapter error
//! whose detail holds such output (R2), no failure text of a report and a
//! count line for marked files (R3), and picks only unmarked cases (R4).
//! `tests::driver_prints_only_through_out` scans those files,
//! `open_check.rs`, `code_checks.rs`, `snapshot_shapes.rs`,
//! `system_error_shapes.rs`, `execa_shapes.rs` and `unseen_links.rs` for
//! every other way to print or fail (R5).
//!
//! A measurement (`twenty_integration.rs`, #292) runs in a third mode,
//! [`Out::measuring`]: an error, a panic's included, is its kind and how
//! often each of a fixed list of codes stands in it, never its text.
//!
//! The marked files come from the checkout itself, before anything runs:
//! every file whose bytes hold [`LICENCE_MARK`].

use std::collections::BTreeSet;
use std::fmt::Display;
use std::io::{self, Write as _};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use boneli_app::{ReplicaError, TestReport, WorkspaceBytes};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use crate::TreeRule;

#[cfg(test)]
mod tests;

/// The text that marks a file as under the Twenty Commercial License.
pub(crate) const LICENCE_MARK: &[u8] = b"@license Enterprise";

/// The shortest marked case name the screen matches: a shorter one is
/// likelier a word of any line than a name (`works`), and a full jest name
/// joins every `describe` title before the test's own.
const MIN_NAME_BYTES: usize = 12;

/// The prefix of every printed line, as the other pod tests print it.
const PREFIX: &str = "replica acceptance: ";

/// Whether a file's bytes hold [`LICENCE_MARK`].
pub(crate) fn is_marked(data: &[u8]) -> bool {
    data.windows(LICENCE_MARK.len()).any(|w| w == LICENCE_MARK)
}

/// The marked files of a checkout, by their path from the workspace root,
/// and the names of the cases a report gave them.
#[derive(Clone, Default)]
pub(crate) struct Marked {
    files: BTreeSet<String>,
    names: BTreeSet<String>,
}

impl Marked {
    /// Every file of the workspace whose bytes hold [`LICENCE_MARK`].
    pub(crate) fn of_workspace(workspace: &WorkspaceBytes) -> Result<Marked, String> {
        let decoded = Workspace::<TreeRule>::decode(workspace.as_bytes(), DEFAULT_MAX_NODES)
            .map_err(|e| format!("the workspace does not decode: {e}"))?;
        let mut files = BTreeSet::new();
        for (path, _, data) in decoded.iter() {
            if is_marked(data) {
                files.insert(String::from_utf8_lossy(path.as_bytes()).into_owned());
            }
        }
        Ok(Marked {
            files,
            names: BTreeSet::new(),
        })
    }

    /// Whether `file`, from the workspace root, is marked.
    pub(crate) fn contains(&self, file: &str) -> bool {
        self.files.contains(file)
    }

    /// Marks a file the test planted itself.
    pub(crate) fn add_file(&mut self, file: &str) {
        self.files.insert(file.to_owned());
    }

    /// Keeps the names of the cases `report` gives marked files, so a name
    /// that reaches a text without its file is screened too; not a name an
    /// unmarked file's case has too, which is no name of marked code alone
    /// (`should be defined`).
    pub(crate) fn add_names(&mut self, report: &TestReport) {
        let cases = || report.runs.iter().flat_map(|r| &r.cases);
        let unmarked: BTreeSet<&str> = cases()
            .filter(|c| !self.files.contains(&c.file))
            .map(|c| c.name.trim())
            .collect();
        let marked: Vec<String> = cases()
            .filter(|c| self.files.contains(&c.file))
            .map(|c| c.name.trim())
            .filter(|n| n.len() >= MIN_NAME_BYTES && !unmarked.contains(n))
            .map(str::to_owned)
            .collect();
        self.names.extend(marked);
    }

    /// How many files are marked.
    pub(crate) fn len(&self) -> usize {
        self.files.len()
    }

    /// How many case names are kept.
    pub(crate) fn names(&self) -> usize {
        self.names.len()
    }

    /// Whether `text` names a marked file in a form jest writes it: as
    /// the report's `file` (from the workspace root), absolute under
    /// `/workspace/` (which holds that form), or from its package's
    /// directory, as a stack frame relative to jest's `rootDir` gives it;
    /// or holds a kept case name.
    fn named_in(&self, text: &str) -> bool {
        self.files.iter().any(|f| names_file(text, f))
            || self.names.iter().any(|n| text.contains(n.as_str()))
    }

    /// How many distinct marked files `text` names, in every form
    /// [`Marked::named_in`] matches a file: the count a check's tail
    /// prints in place of its text (#291).
    pub(crate) fn count_named(&self, text: &str) -> usize {
        self.files.iter().filter(|f| names_file(text, f)).count()
    }
}

/// Whether `text` names `file` (from the workspace root) as itself, which
/// its absolute form under `/workspace/` holds, or from its package's
/// directory.
fn names_file(text: &str, file: &str) -> bool {
    text.contains(file) || package_relative(file).is_some_and(|rest| text.contains(rest))
}

/// `packages/<package>/<rest>` as `<rest>`.
fn package_relative(file: &str) -> Option<&str> {
    let rest = file.strip_prefix("packages/")?;
    let (_, rest) = rest.split_once('/')?;
    (!rest.is_empty()).then_some(rest)
}

/// The kind of an adapter error, without its detail.
pub(crate) fn kind(error: &ReplicaError) -> &'static str {
    match error {
        ReplicaError::Config { .. } => "Config",
        ReplicaError::Prepare { .. } => "Prepare",
        ReplicaError::Unhealthy { .. } => "Unhealthy",
        ReplicaError::Setup { .. } => "Setup",
        ReplicaError::Data { .. } => "Data",
        ReplicaError::NoReport { .. } => "NoReport",
        ReplicaError::Selection { .. } => "Selection",
        ReplicaError::UnknownPrepared => "UnknownPrepared",
        ReplicaError::UnknownPod => "UnknownPod",
        ReplicaError::Failed { .. } => "Failed",
    }
}

/// How often each of a fixed list of error codes and of our own phrases
/// stands in a withheld text, and its length: what failed, without a word
/// of the text itself.
pub(crate) fn codes(text: &str) -> String {
    const KNOWN: &[&str] = &[
        "EACCES",
        "EADDRINUSE",
        "EAI_AGAIN",
        "ECONNREFUSED",
        "ECONNRESET",
        "EMFILE",
        "ENOENT",
        "ENOMEM",
        "ENOSPC",
        "ENOTFOUND",
        "EPERM",
        "EROFS",
        "ETIMEDOUT",
        "MODULE_NOT_FOUND",
        "ERR_REQUIRE_ESM",
        "SyntaxError",
        "TypeError",
        "ReferenceError",
        "permission denied",
        "must be superuser",
        "must be owner",
        "already exists",
        "does not exist",
        "heap out of memory",
        "Exceeded timeout",
        "Cannot find module",
        "os error",
        "boneli services:",
        "boneli app:",
        "boneli:",
        // The adapter's own words for what it refused.
        "the placement deadline",
        "standard output passed output_bytes",
        "error output passed output_bytes",
        "the report holds the case",
        "holds no case",
        "another file",
        "a case named after the file",
        "the suite left no report",
    ];
    let mut shown = format!("{} B", text.len());
    for known in KNOWN {
        let n = text.matches(known).count();
        if n > 0 {
            shown.push_str(&format!(", {known:?} x {n}"));
        }
    }
    shown
}

/// Where the printed lines go.
pub(crate) struct Out {
    /// `Some` in redacted mode: what the screen withholds.
    marked: Option<Mutex<Marked>>,
    /// No word of an error or of a command's output, of an unmarked file
    /// neither: [`codes`] in its place ([`Out::measuring`]).
    counts_only: bool,
    /// While [`Out::capture`] runs: the lines, instead of stdout.
    capture: Mutex<Option<Vec<String>>>,
}

impl Out {
    /// Prints what it is given.
    pub(crate) fn plain() -> Out {
        Out {
            marked: None,
            counts_only: false,
            capture: Mutex::new(None),
        }
    }

    /// Screens every text; no file is marked until [`Out::set_marked`].
    pub(crate) fn redacted() -> Out {
        Out {
            marked: Some(Mutex::new(Marked::default())),
            counts_only: false,
            capture: Mutex::new(None),
        }
    }

    /// As [`Out::redacted`], and every error is its kind and [`codes`],
    /// whoever's it is: a measurement (#292) runs files no one has read the
    /// output of, and an error may name a case of an unmarked file, which
    /// the screen lets through.
    pub(crate) fn measuring() -> Out {
        Out {
            counts_only: true,
            ..Out::redacted()
        }
    }

    /// Whether this is [`Out::measuring`].
    pub(crate) fn is_measuring(&self) -> bool {
        self.counts_only
    }

    /// An error or an output as it may be printed: [`codes`] of it in a
    /// measurement, else itself, for the screen.
    pub(crate) fn detail(&self, text: &impl Display) -> String {
        let text = text.to_string();
        if self.counts_only { codes(&text) } else { text }
    }

    pub(crate) fn is_redacted(&self) -> bool {
        self.marked.is_some()
    }

    /// Runs `f` on the marked set, in redacted mode.
    pub(crate) fn marked<T>(&self, f: impl FnOnce(&mut Marked) -> T) -> Option<T> {
        self.marked
            .as_ref()
            .map(|m| f(&mut m.lock().unwrap_or_else(PoisonError::into_inner)))
    }

    /// Whether `file` is marked; never in plain mode.
    pub(crate) fn is_marked_file(&self, file: &str) -> bool {
        self.marked(|m| m.contains(file)).unwrap_or(false)
    }

    /// `text` as it may be printed: whole in plain mode or when it names
    /// nothing marked, else a line that says what was withheld.
    pub(crate) fn screen(&self, text: &str) -> String {
        match self.marked(|m| m.named_in(text)) {
            Some(true) => format!("<withheld: names a marked file or case, {} B>", text.len()),
            _ => text.to_owned(),
        }
    }

    /// An adapter error as it may be printed (R2): in redacted mode the
    /// kind alone for the variants whose detail holds the output of a
    /// command in a pod where checkout code runs, the screened text of the
    /// others.
    pub(crate) fn error(&self, error: &ReplicaError) -> String {
        if !self.is_redacted() {
            return error.to_string();
        }
        if self.counts_only {
            return format!("{} ({})", kind(error), codes(&error.to_string()));
        }
        match error {
            ReplicaError::Setup { .. }
            | ReplicaError::Unhealthy { .. }
            | ReplicaError::Data { .. }
            | ReplicaError::Failed { .. } => {
                format!("{} (detail withheld: command output)", kind(error))
            }
            other => self.screen(&other.to_string()),
        }
    }

    /// Prints one line (or block) after the prefix.
    pub(crate) fn say(&self, text: impl AsRef<str>) {
        let line = format!("{PREFIX}{}", self.screen(text.as_ref()));
        let mut capture = self.capture.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lines) = capture.as_mut() {
            lines.push(line);
            return;
        }
        drop(capture);
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }

    /// Fails the test with a screened text.
    pub(crate) fn fail(&self, text: impl AsRef<str>) -> ! {
        let text = format!("{PREFIX}{}", self.screen(text.as_ref()));
        std::panic::panic_any(text)
    }

    /// Fails with `text()` unless `holds`.
    pub(crate) fn check(&self, holds: bool, text: impl FnOnce() -> String) {
        if !holds {
            self.fail(text());
        }
    }

    /// The value, or a failure naming `what` and the error.
    pub(crate) fn must<T, E: Display>(&self, result: Result<T, E>, what: &str) -> T {
        match result {
            Ok(v) => v,
            Err(e) => self.fail(format!("{what}: {}", self.detail(&e))),
        }
    }

    /// The value, or a failure naming `what` and the adapter error (R2).
    pub(crate) fn must_replica<T>(&self, result: Result<T, ReplicaError>, what: &str) -> T {
        match result {
            Ok(v) => v,
            Err(e) => self.fail(format!("{what}: {}", self.error(&e))),
        }
    }

    /// The value, or a failure naming `what`.
    pub(crate) fn some<T>(&self, value: Option<T>, what: &str) -> T {
        match value {
            Some(v) => v,
            None => self.fail(format!("{what}: none")),
        }
    }

    /// `f`, and a line with its wall time.
    pub(crate) fn timed<T>(&self, what: &str, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        self.say(format!("{what}: {:.1} s", started.elapsed().as_secs_f64()));
        out
    }

    /// `f`, with every line it prints kept instead of printed.
    pub(crate) fn capture<T>(&self, f: impl FnOnce() -> T) -> (T, Vec<String>) {
        *self.capture.lock().unwrap_or_else(PoisonError::into_inner) = Some(Vec::new());
        let out = f();
        let lines = self
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_default();
        (out, lines)
    }
}
