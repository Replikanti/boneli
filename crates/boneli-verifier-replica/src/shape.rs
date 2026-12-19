//! The reproduction test's shape (ADR-065, D4; #17 STOP 1, decision 1):
//! exactly one new regular file, at a path the citation rule accepts.
//!
//! The patch from the base to the base with the test applied must hold
//! exactly one change, absent on the base and an `EntryKind::File` after.
//! So the test cannot edit code the fix then reverts, cannot remove or
//! replace a file, and cannot add a symlink, an executable or a gitlink.
//! Every refusal names the rule and the count or the kind, never the
//! agent's bytes or path.
//!
//! [`snapshot_file_on_base`] refuses a test whose default snapshot file
//! is already on the base (ADR-104, D4): a `.snap` left by a removed test
//! that a new test of the same name would read its expectation from.

use boneli_app::{JobFailure, RelativePath, TreeFiles};
use boneli_domain::{EntryKind, Patch, UnreadablePath};

use crate::failure;

fn refused(why: String) -> JobFailure {
    failure(
        "the reproduction test",
        &format!("must add exactly one new regular file: {why}"),
    )
}

/// The patch and the path of its one new test file, or the refusal.
pub(crate) fn new_test_file(
    patch: Result<Patch, UnreadablePath>,
) -> Result<(Patch, RelativePath), JobFailure> {
    let patch = match patch {
        Ok(patch) => patch,
        Err(unreadable) => {
            return Err(refused(format!(
                "a path of the tree is not UTF-8 ({unreadable:?})"
            )));
        }
    };
    let [change] = patch.changes.as_slice() else {
        return Err(refused(format!("it holds {} changes", patch.changes.len())));
    };
    if change.before.is_some() {
        let how = if change.after.is_some() {
            "changes"
        } else {
            "removes"
        };
        return Err(refused(format!("it {how} an existing path")));
    }
    match &change.after {
        Some(entry) if entry.kind == EntryKind::File => {}
        Some(entry) => return Err(refused(format!("it adds a {:?}", entry.kind))),
        None => return Err(refused(String::from("its change adds nothing"))),
    }
    let file = RelativePath::parse(&change.path).map_err(|problem| {
        refused(format!(
            "its path is one the citation rule refuses ({problem:?})"
        ))
    })?;
    Ok((patch, file))
}

/// The default path of `file`'s snapshot file under vitest's and jest's
/// resolver: `<parent>/__snapshots__/<name>.snap`, and
/// `__snapshots__/<name>.snap` for a file at the root.
fn default_snapshot_path(file: &RelativePath) -> String {
    match file.as_str().rsplit_once('/') {
        Some((parent, name)) => format!("{parent}/__snapshots__/{name}.snap"),
        None => format!("__snapshots__/{}.snap", file.as_str()),
    }
}

/// Refuses the test `file` when the listing `base` (the base, or the base
/// with the test, which adds only `file`) holds an entry at its default
/// snapshot path, a file in `files` or anything in `others` (ADR-104,
/// D4). Paths compare as written: vitest and jest read exactly
/// `__snapshots__`. The refusal names the rule, never the path.
pub(crate) fn snapshot_file_on_base(
    file: &RelativePath,
    base: &TreeFiles,
) -> Result<(), JobFailure> {
    let path = default_snapshot_path(file);
    let held = base.files.iter().any(|f| f.as_str() == path)
        || base.others.iter().any(|o| o.as_bytes() == path.as_bytes());
    if held {
        Err(failure(
            "the reproduction test",
            "must not be a test whose snapshot file is already on the base: the base holds an \
             entry at its default snapshot path, which the test would read its expectation from",
        ))
    } else {
        Ok(())
    }
}
