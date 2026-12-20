//! The fix gate's code class and what pod D puts back (ADR-108, D1 and
//! D3).
//!
//! A path is code when its last component ends with one of the 11
//! extensions `tsc` adds to a module path ([`MODULE_EXTENSIONS`]), byte
//! for byte, and is longer than that extension. Every other file can carry
//! the expected value of a test: a snapshot, a fixture, a locale, a
//! marker, a document (#375). The class is narrow on purpose: a file
//! wrongly taken for data stays in D as the fix has it, which can only
//! make D pass and refuse the fix, while one wrongly taken for code would
//! be put back, which could hide a planted expectation.
//!
//! [`split`] reads every change of the fix's patch but the one at the
//! test's path. Pod D is F's tree with each change of
//! [`CodeSplit::reverts`] back at the base's bytes, so the base's code
//! meets every other change of the fix. A code change goes back only when
//! `Git::with_files` puts it back exactly: a modification whose two sides
//! are the same kind of regular file, or the removal of a regular file
//! that is not executable when no other change of the patch adds an entry
//! at an ancestor of its path or beneath it. Every other code change stays
//! as the fix has it (an addition, a kind change, a link, a gitlink, a
//! removed executable, a path that is no [`RelativePath`] or is repository
//! metadata): keeping more of the fix in D can only make D pass more
//! often, which refuses, so this fails closed.

use boneli_app::RelativePath;
use boneli_app::check_probe::MODULE_EXTENSIONS;
use boneli_domain::{Change, EntryKind, Patch};

/// Whether `path` is code (ADR-108, D1): its last component, after the
/// last `/`, ends with one of [`MODULE_EXTENSIONS`] byte for byte and is
/// longer than it.
pub(crate) fn is_code(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    MODULE_EXTENSIONS
        .iter()
        .any(|x| name.len() > x.len() && name.ends_with(x))
}

/// The fix's changes outside the test's path, by class (ADR-108, D2 and
/// D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeSplit {
    /// Some change is at a code path.
    pub(crate) code: bool,
    /// Some change is at another path.
    pub(crate) data: bool,
    /// The code changes pod D puts back, each with the base's bytes, in
    /// the patch's ascending path order.
    pub(crate) reverts: Vec<(RelativePath, Vec<u8>)>,
}

/// Whether an entry kind is a regular file, executable or not.
fn regular(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

/// Whether one path is the other or lies beneath it, by components.
fn at_or_beneath(path: &str, above: &str) -> bool {
    path.strip_prefix(above)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The base's bytes of a code change that `with_files` puts back exactly,
/// else `None` (see the module documentation).
fn put_back(change: &Change, patch: &Patch) -> Option<(RelativePath, Vec<u8>)> {
    let path = RelativePath::parse(&change.path).ok()?;
    if path.is_repository_metadata() {
        return None;
    }
    let before = change.before.as_ref()?;
    let back = match &change.after {
        Some(after) => regular(before.kind) && after.kind == before.kind,
        None => {
            before.kind == EntryKind::File
                && !patch.changes.iter().any(|other| {
                    other.path != change.path
                        && other.after.is_some()
                        && (at_or_beneath(&change.path, &other.path)
                            || at_or_beneath(&other.path, &change.path))
                })
        }
    };
    back.then(|| (path, before.data.clone()))
}

/// The fix's changes outside `test`, by class, and the code changes pod D
/// puts back (ADR-108, D3).
pub(crate) fn split(patch: &Patch, test: &RelativePath) -> CodeSplit {
    let mut split = CodeSplit {
        code: false,
        data: false,
        reverts: Vec::new(),
    };
    for change in patch.changes.iter().filter(|c| c.path != test.as_str()) {
        if !is_code(&change.path) {
            split.data = true;
            continue;
        }
        split.code = true;
        if let Some(back) = put_back(change, patch) {
            split.reverts.push(back);
        }
    }
    split
}
