//! The reproduction test's shape (ADR-065, D4; #17 STOP 1, decision 1):
//! exactly one new regular file, at a path the citation rule accepts.
//!
//! The patch from the base to the base with the test applied must hold
//! exactly one change, absent on the base and an `EntryKind::File` after.
//! So the test cannot edit code the fix then reverts, cannot remove or
//! replace a file, and cannot add a symlink, an executable or a gitlink.
//! Every refusal names the rule and the count or the kind, never the
//! agent's bytes or path.

use boneli_app::{JobFailure, RelativePath};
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
