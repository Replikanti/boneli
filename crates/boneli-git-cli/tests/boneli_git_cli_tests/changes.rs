//! `changes_between` (ADR-079, D3) on `GitCli`: the node cap on either
//! side, and that it reads the two byte strings only. Its merge walk has
//! unit tests in `src/cli.rs`; the `Git` contract checks it against
//! `patch_between`.

use std::fs;
use std::path::{Path, PathBuf};

use boneli_app::{Git, GitError, WorkspaceChanges};
use boneli_git_cli::Kind;

use crate::support::{TempDir, encode, host_git, open, tpath, write_executable};

/// A flat workspace of `n` files, `f0` to `f<n-1>`: `n` nodes.
fn flat(n: usize, content: &[u8]) -> Vec<u8> {
    encode(
        (0..n)
            .map(|k| (tpath(&format!("f{k}")), Kind::File, content.to_vec()))
            .collect(),
    )
}

/// A workspace of more nodes than the cap is `Failed` on either side, never
/// a partial list; at the cap it is read (ADR-079, D3).
#[test]
fn changes_between_over_the_node_cap_fails() {
    let tmp = TempDir::new("changes-cap");
    let git = open(&tmp, &host_git(), 3);
    let at = flat(3, b"a");
    let over = flat(4, b"a");
    let want = WorkspaceChanges {
        changed: vec![tpath("f0"), tpath("f1"), tpath("f2")],
        ..WorkspaceChanges::default()
    };
    assert_eq!(git.changes_between(&at, &flat(3, b"b")), Ok(want));
    for (which, from, to) in [("first", &over, &at), ("second", &at, &over)] {
        let got = git.changes_between(from, to);
        assert!(
            matches!(&got, Err(GitError::Failed { detail }) if detail.contains("node cap")),
            "{which}: {got:?}"
        );
    }
}

/// Every name beneath `dir`, as paths relative to it, sorted.
fn tree_of(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).expect("read a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            out.push(path.strip_prefix(dir).expect("beneath").to_path_buf());
        }
    }
    out.sort();
    out
}

/// `changes_between` starts no process and writes nothing under the
/// adapter's root: a git that logs every start logs none for it, and the
/// root holds the same names before and after (ADR-079, D3).
#[test]
fn changes_between_starts_no_process_and_writes_nothing() {
    let tmp = TempDir::new("changes-quiet");
    let log = tmp.path().join("starts.log");
    let logging = tmp.path().join("logging-git");
    write_executable(
        &logging,
        format!(
            "#!/bin/sh\necho start >> '{log}'\nexec '{real}' \"$@\"\n",
            log = log.display(),
            real = host_git().display()
        )
        .as_bytes(),
    );
    let git = open(&tmp, &logging, boneli_git_cli::DEFAULT_MAX_NODES);
    let starts = || fs::read_to_string(&log).unwrap_or_default().lines().count();
    let before = (starts(), tree_of(git.root()));
    assert!(before.0 > 0, "the logging git logged no start at open");
    let from = flat(2, b"a");
    let to = encode(vec![
        (tpath(".git/config"), Kind::File, b"[core]\n".to_vec()),
        (tpath("f0"), Kind::Executable, b"a".to_vec()),
        (tpath("f2"), Kind::File, b"new".to_vec()),
    ]);
    let got = git.changes_between(&from, &to).expect("changes_between");
    assert_eq!(
        got,
        WorkspaceChanges {
            changed: vec![tpath("f0")],
            removed: vec![tpath("f1")],
            added: vec![tpath(".git/config"), tpath("f2")],
            added_links: Vec::new(),
        }
    );
    assert!(git.changes_between(&from[..from.len() - 1], &to).is_err());
    assert_eq!((starts(), tree_of(git.root())), before);
}
