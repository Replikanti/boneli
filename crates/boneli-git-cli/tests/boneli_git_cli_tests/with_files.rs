//! `with_files` (ADR-072, D13): a new checkout with files written into the
//! tree, each file's mode kept, an absent path a regular file with its
//! directories, and every entry a workspace cannot take at a path refused
//! before anything is written.

use boneli_app::{CheckoutId, Git, RelativePath};
use boneli_domain::EntryKind;

use crate::support::{Source, TempDir, cli, sha};

fn rel(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a relative path")
}

/// A source with a regular file, an executable, a symlink and a gitlink.
fn base(tmp: &TempDir) -> (impl Git, CheckoutId) {
    let source = Source::new(tmp, "src", false);
    source.write("t/a.test.js", b"test a\n", false);
    source.write("bin/run.test.js", b"echo\n", true);
    source.link("t/link.test.js", "a.test.js");
    source.gitlink("mod", "1234567890123456789012345678901234567890");
    let commit = source.commit("base");
    let git = cli(tmp);
    let checkout = git.fetch_base(&source.url(), &sha(&commit)).expect("fetch");
    (git, checkout)
}

#[test]
fn with_files_keeps_modes_and_adds_files() {
    let tmp = TempDir::new("with-files");
    let (git, c) = base(&tmp);
    let made = git
        .with_files(
            &c,
            &[
                (rel("t/a.test.js"), b"test a\nblock\n".to_vec()),
                (rel("bin/run.test.js"), b"echo\nblock\n".to_vec()),
                (rel("t/deep/er/token"), Vec::new()),
                (rel("top"), b"\xff\x00raw".to_vec()),
            ],
        )
        .expect("with_files");
    let read = |c: &CheckoutId, p: &str| git.read(c, &rel(p)).expect("read");
    assert_eq!(
        read(&made, "t/a.test.js").as_deref(),
        Some(&b"test a\nblock\n"[..])
    );
    assert_eq!(read(&made, "t/deep/er/token").as_deref(), Some(&b""[..]));
    assert_eq!(read(&made, "top").as_deref(), Some(&b"\xff\x00raw"[..]));
    assert_eq!(read(&c, "t/a.test.js").as_deref(), Some(&b"test a\n"[..]));
    assert_eq!(read(&c, "top"), None);
    let patch = git.patch_between(&c, &made).expect("patch").expect("paths");
    let kinds: Vec<(&str, Option<EntryKind>, Option<EntryKind>)> = patch
        .changes
        .iter()
        .map(|c| {
            (
                c.path.as_str(),
                c.before.as_ref().map(|e| e.kind),
                c.after.as_ref().map(|e| e.kind),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (
                "bin/run.test.js",
                Some(EntryKind::Executable),
                Some(EntryKind::Executable)
            ),
            ("t/a.test.js", Some(EntryKind::File), Some(EntryKind::File)),
            ("t/deep/er/token", None, Some(EntryKind::File)),
            ("top", None, Some(EntryKind::File)),
        ]
    );
    // The symlink and the gitlink stay as they were.
    assert!(patch.changes.iter().all(|c| !c.path.starts_with("mod")));
    // An empty list is the same tree.
    let same = git.with_files(&c, &[]).expect("empty");
    assert!(
        git.patch_between(&c, &same)
            .expect("patch")
            .expect("paths")
            .changes
            .is_empty()
    );
}

/// A symlink, a gitlink or a directory at the path, a path beneath a file,
/// a symlink or a gitlink, a file and then a path beneath it in one call,
/// repository metadata and a `.git` look-alike: each an error, and the
/// checkout it was asked of unchanged.
#[test]
fn with_files_refuses_what_a_file_cannot_replace() {
    let tmp = TempDir::new("with-files-refused");
    let (git, c) = base(&tmp);
    for files in [
        vec![(rel("t/link.test.js"), b"x".to_vec())],
        vec![(rel("mod"), b"x".to_vec())],
        vec![(rel("t"), b"x".to_vec())],
        vec![(rel("t/a.test.js/under"), b"x".to_vec())],
        vec![(rel("t/link.test.js/under"), b"x".to_vec())],
        vec![(rel("mod/under"), b"x".to_vec())],
        vec![
            (rel("new"), b"x".to_vec()),
            (rel("new/under"), b"x".to_vec()),
        ],
        vec![
            (rel("deep/new/x"), b"x".to_vec()),
            (rel("deep/new"), b"x".to_vec()),
        ],
        vec![(rel(".git/config"), b"x".to_vec())],
        vec![(rel("sub/.git/hooks/pre-commit"), b"x".to_vec())],
        vec![(rel(".GIT/config"), b"x".to_vec())],
        vec![(rel("t/ok"), b"x".to_vec()), (rel("t"), b"x".to_vec())],
    ] {
        let got = git.with_files(&c, &files);
        assert!(got.is_err(), "{files:?}: {got:?}");
    }
    assert_eq!(
        git.read(&c, &rel("t/a.test.js")).expect("read").as_deref(),
        Some(&b"test a\n"[..])
    );
}
