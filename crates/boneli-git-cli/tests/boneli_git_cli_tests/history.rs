//! `snapshot-holds-only-the-base` (ADR-100, D1) on real git: wrappers
//! around `GitCli` that plant what a wrong fetch or pack would leave in the
//! base's snapshot, each of which the clause must refuse, hooks that read
//! less than the snapshot holds, which its guards must refuse, and the
//! entries `PackHistory` has no reader for.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use boneli_app::contract::git::{Held, History, run};
use boneli_app::contract::{self};
use boneli_app::{
    BranchName, CheckoutId, CommitInfo, Git, GitError, RelativePath, RepoUrl, WorkspaceChanges,
};
use boneli_domain::{CommitSha, Patch, UnreadablePath};
use boneli_git_cli::{GitCli, Kind};

use crate::support::history::read_snapshot_git;
use crate::support::{
    HostRemote, LATER_ONLY, LATER_PATH, PackHistory, TempDir, Trip, base_only_of, cli,
    contract_source, decode, edit, encode, fgit, host_git, later_of, repository, retarget, sha,
    tpath,
};

/// What `patch_between` returns.
type PatchResult = Result<Result<Patch, UnreadablePath>, GitError>;

/// `GitCli` whose snapshots carry `extra` metadata entries and, when
/// given, `index` for their `.git/index`: what a fetch or pack of more
/// than the base would leave. Every snapshot does, so the clauses before
/// this one see the same workspace in every round trip, but those of a
/// checkout fetched from `base_only`, the repository that holds the base
/// alone and could not have given more.
struct Leaky {
    inner: GitCli,
    base_only: RepoUrl,
    extra: Vec<(String, Vec<u8>)>,
    index: Option<Vec<u8>>,
    clean: Mutex<Vec<CheckoutId>>,
}

impl Git for Leaky {
    fn fetch_base(&self, r: &RepoUrl, b: &CommitSha) -> Result<CheckoutId, GitError> {
        let c = self.inner.fetch_base(r, b)?;
        if *r == self.base_only {
            self.clean.lock().expect("not poisoned").push(c.clone());
        }
        Ok(c)
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        self.inner.read(c, p)
    }
    fn files(&self, c: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        self.inner.files(c)
    }
    fn with_files(
        &self,
        c: &CheckoutId,
        f: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.inner.with_files(c, f)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        let own = self.inner.snapshot(c)?;
        if self.clean.lock().expect("not poisoned").contains(c) {
            return Ok(own);
        }
        let mut list: Vec<(boneli_app::TreePath, Kind, Vec<u8>)> = decode(&own)
            .iter()
            .filter(|(p, _, _)| self.index.is_none() || p.as_bytes() != b".git/index")
            .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
            .collect();
        if let Some(index) = &self.index {
            list.push((tpath(".git/index"), Kind::File, index.clone()));
        }
        for (p, d) in &self.extra {
            list.push((tpath(p), Kind::File, d.clone()));
        }
        Ok(encode(list))
    }
    fn diff(&self, c: &CheckoutId, w: &[u8]) -> Result<Vec<u8>, GitError> {
        self.inner.diff(c, w)
    }
    fn changes_between(&self, a: &[u8], b: &[u8]) -> Result<WorkspaceChanges, GitError> {
        self.inner.changes_between(a, b)
    }
    fn apply(&self, c: &CheckoutId, d: &[u8]) -> Result<CheckoutId, GitError> {
        self.inner.apply(c, d)
    }
    fn patch_between(&self, b: &CheckoutId, a: &CheckoutId) -> PatchResult {
        self.inner.patch_between(b, a)
    }
    fn push(&self, c: &CheckoutId, b: &BranchName, i: &CommitInfo) -> Result<CommitSha, GitError> {
        self.inner.push(c, b, i)
    }
}

/// The test's own git in `dir` with `stdin` fed to it and `vars` set.
fn piped(dir: &Path, args: &[&str], stdin: &[u8], vars: &[(&str, &Path)]) -> Vec<u8> {
    let mut child = Command::new(host_git())
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .envs(vars.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start git");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin)
        .expect("feed git");
    let out = child.wait_with_output().expect("wait for git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A pack of `ids` from `src`, written under `scratch`, as the metadata
/// entries `.git/objects/pack/pack-<name>.{pack,idx}`.
fn pack_of(src: &Path, scratch: &Path, ids: &[String]) -> Vec<(String, Vec<u8>)> {
    std::fs::create_dir_all(scratch).expect("scratch");
    let prefix = scratch.join("p");
    let mut list = ids.join("\n");
    list.push('\n');
    let out = piped(
        src,
        &["pack-objects", "-q", &prefix.display().to_string()],
        list.as_bytes(),
        &[],
    );
    let name = String::from_utf8(out).expect("a pack name");
    let name = name.trim();
    ["pack", "idx"]
        .iter()
        .map(|ext| {
            let data = std::fs::read(scratch.join(format!("p-{name}.{ext}"))).expect("pack file");
            (format!(".git/objects/pack/pack-{name}.{ext}"), data)
        })
        .collect()
}

/// The objects of `base..later` in `src` whose type is in `kinds`.
fn later_objects(src: &Path, base: &str, later: &str, kinds: &[&str]) -> Vec<String> {
    fgit(src, &["rev-list", "--objects", &format!("{base}..{later}")])
        .lines()
        .map(|line| line.split(' ').next().unwrap_or_default().to_owned())
        .filter(|id| kinds.contains(&fgit(src, &["cat-file", "-t", id]).as_str()))
        .collect()
}

/// The suite over `Leaky` on the contract source, with `history`.
fn suite(
    tmp: &TempDir,
    extra: Vec<(String, Vec<u8>)>,
    index: Option<Vec<u8>>,
    history: &impl History<Leaky>,
) -> Result<(), contract::Violation> {
    let (source, base) = contract_source(tmp);
    let trip = Trip::new(tmp);
    let make = || {
        let leaky = Leaky {
            inner: cli(tmp),
            base_only: base_only_of(&source).url(),
            extra: extra.clone(),
            index: index.clone(),
            clean: Mutex::new(Vec::new()),
        };
        repository(leaky, &source, &base, trip.metadata())
    };
    run(make, edit, retarget, &trip, &HostRemote, history)
}

/// The clause's detail, after checking that the clause is the one failing.
fn history_detail(result: Result<(), contract::Violation>) -> String {
    let Err(contract::Violation { clause, detail, .. }) = result else {
        panic!("the suite passed: {result:?}");
    };
    assert_eq!(clause, "snapshot-holds-only-the-base", "{detail}");
    detail
}

/// A hook that reads nothing.
struct Blind;

impl<G> History<G> for Blind {
    fn held(&self, _: &G, _: &[u8]) -> Result<Held, String> {
        Ok(Held::default())
    }
}

/// `PackHistory` that drops every commit it names.
struct CommitLess(PackHistory);

impl<G> History<G> for CommitLess {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let held = self.0.held(adapter, snapshot)?;
        Ok(Held {
            commits: Vec::new(),
            ..held
        })
    }
}

/// A hook that reads no metadata is refused on `GitCli`, whose later
/// snapshot holds its texts in the clear in the work tree: the guard does
/// not take those bytes for a read (review of PR #366, finding 1).
#[test]
fn blind_hook_is_a_fixture_violation() {
    let tmp = TempDir::new("history-blind");
    let detail = history_detail(suite(&tmp, Vec::new(), None, &Blind));
    assert!(
        detail.starts_with(
            "fixture: the history hook reports no metadata in the later snapshot with 3 \
             metadata entries planted"
        ),
        "{detail}"
    );
}

/// A blind hook does not let a full pack of the later commit through:
/// the same leak passes `PackHistory` only to `no-later-object`.
#[test]
fn blind_hook_does_not_pass_a_full_leak() {
    let tmp = TempDir::new("history-blind-leak");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["commit", "tree", "blob"]);
    let extra = pack_of(&source.dir, &tmp.path().join("pack"), &ids);
    let control = history_detail(suite(
        &TempDir::new("history-blind-leak-control"),
        extra.clone(),
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(control.starts_with("no-later-object: "), "{control}");
    let blind = history_detail(suite(
        &TempDir::new("history-blind-leak-run"),
        extra,
        None,
        &Blind,
    ));
    assert!(blind.starts_with("fixture: "), "{blind}");
}

/// A hook that reads the objects but names no commit is refused, so
/// `no-later-object` is never checked against an empty list (QA of PR
/// #366).
#[test]
fn commit_less_hook_is_a_fixture_violation() {
    let tmp = TempDir::new("history-commit-less");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &CommitLess(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with(
            "fixture: the history hook names 0 commits in the later commit's snapshot"
        ),
        "{detail}"
    );
}

/// The later commit's trees in a pack and an index read from its tree
/// carry no commit id and not the content of the fix, but they name the
/// file the fix adds (review of PR #366, finding 2, probe P1).
#[test]
fn later_trees_and_index_are_a_violation() {
    let tmp = TempDir::new("history-trees");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["tree"]);
    assert!(!ids.is_empty());
    let extra = pack_of(&source.dir, &tmp.path().join("pack"), &ids);
    let index_file = tmp.path().join("later-index");
    piped(
        &source.dir,
        &["read-tree", &format!("{later}^{{tree}}")],
        b"",
        &[("GIT_INDEX_FILE", &index_file)],
    );
    let index = std::fs::read(&index_file).expect("the later index");
    // The leak is real: the base snapshot holds the later root tree.
    let leaky = Leaky {
        inner: cli(&tmp),
        base_only: base_only_of(&source).url(),
        extra: extra.clone(),
        index: Some(index.clone()),
        clean: Mutex::new(Vec::new()),
    };
    let c = leaky.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let snapshot = leaky.snapshot(&c).expect("snapshot");
    let held = read_snapshot_git(tmp.path(), &snapshot).expect("read");
    let later_tree = fgit(&source.dir, &["rev-parse", &format!("{later}^{{tree}}")]);
    assert!(held.objects.contains_key(&later_tree));
    let detail = history_detail(suite(
        &TempDir::new("history-trees-run"),
        extra.clone(),
        Some(index),
        &PackHistory::new(&tmp),
    ));
    assert!(detail.starts_with("no-later-bytes: "), "{detail}");
    // The trees alone, with the base's own index, are found decompressed.
    let detail = history_detail(suite(
        &TempDir::new("history-trees-only"),
        extra,
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.starts_with(&format!(
            "no-later-bytes: the later commit's text 1 ({} bytes) occurs in held object",
            LATER_PATH.len()
        )),
        "{detail}"
    );
}

/// The later commit's new blob alone, compressed in a pack, is found only
/// in the decompressed object: the snapshot's bytes do not hold its text
/// (review of PR #366, finding 3).
#[test]
fn later_blob_in_a_pack_is_found_decompressed() {
    let tmp = TempDir::new("history-blob");
    let (source, _) = contract_source(&tmp);
    let later = later_of(&source);
    let blob = fgit(
        &source.dir,
        &["rev-parse", &format!("{later}:{LATER_PATH}")],
    );
    let extra = pack_of(&source.dir, &tmp.path().join("pack"), &[blob]);
    let pack = &extra[0].1;
    assert!(!pack.windows(LATER_ONLY.len()).any(|w| w == LATER_ONLY));
    let detail = history_detail(suite(
        &TempDir::new("history-blob-run"),
        extra,
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.starts_with(&format!(
            "no-later-bytes: the later commit's text 0 ({} bytes) occurs in held object",
            LATER_ONLY.len()
        )),
        "{detail}"
    );
}

/// An object the base does not reach, with no commit id and no text of
/// the later commit, still makes the base snapshot differ from the one a
/// repository with the base alone gives (review of PR #366, finding 2).
#[test]
fn unreached_object_differs_from_base_only() {
    let tmp = TempDir::new("history-unreached");
    let (source, _) = contract_source(&tmp);
    let blob = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "-w", "--stdin"],
        b"an object the base does not reach\n",
        &[],
    ))
    .expect("an id");
    let extra = pack_of(
        &source.dir,
        &tmp.path().join("pack"),
        &[blob.trim().to_owned()],
    );
    let detail = history_detail(suite(
        &TempDir::new("history-unreached-run"),
        extra,
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(detail.starts_with("same-as-base-only: "), "{detail}");
}

/// A full pack of the later commit stored outside `objects/pack` is an
/// entry `PackHistory` has no reader for, so it fails closed (review of
/// PR #366, finding 4, probe P3).
#[test]
fn pack_outside_objects_is_a_violation() {
    let tmp = TempDir::new("history-outside");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["commit", "tree", "blob"]);
    let pack = pack_of(&source.dir, &tmp.path().join("pack"), &ids)
        .swap_remove(0)
        .1;
    let detail = history_detail(suite(
        &TempDir::new("history-outside-run"),
        vec![(String::from(".git/later.pack"), pack)],
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.starts_with(
            "the history hook cannot read the later snapshot: no reader for metadata entry"
        ),
        "{detail}"
    );
}

/// Every metadata entry `PackHistory` has no reader for is an error:
/// git's other object stores and caches, a hook, a pack index without its
/// pack or not the one `index-pack` writes, and metadata of a nested
/// repository.
#[test]
fn unread_metadata_is_an_error() {
    let tmp = TempDir::new("history-unread");
    let (source, base) = contract_source(&tmp);
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let snapshot = git.snapshot(&c).expect("snapshot");
    read_snapshot_git(tmp.path(), &snapshot).expect("the adapter's own snapshot reads");
    let (pack, idx) = decode(&snapshot)
        .iter()
        .filter(|(p, _, _)| p.as_bytes().starts_with(b".git/objects/pack/"))
        .map(|(p, _, d)| {
            (
                String::from_utf8_lossy(p.as_bytes()).into_owned(),
                d.to_vec(),
            )
        })
        .partition::<Vec<_>, _>(|(p, _)| p.ends_with(".pack"));
    assert_eq!((pack.len(), idx.len()), (1, 1));
    let stem = pack[0].0.trim_end_matches(".pack").to_owned();
    let mut bad_idx = idx[0].1.clone();
    let last = bad_idx.len() - 1;
    bad_idx[last] ^= 1;
    let planted: Vec<(String, Vec<u8>)> = vec![
        (format!("{stem}.rev"), b"RIDX".to_vec()),
        (format!("{stem}.bitmap"), b"BITM".to_vec()),
        (format!("{stem}.keep"), Vec::new()),
        (format!("{stem}.promisor"), Vec::new()),
        (
            String::from(".git/objects/pack/multi-pack-index"),
            b"MIDX".to_vec(),
        ),
        (
            String::from(".git/objects/info/commit-graph"),
            b"CGPH".to_vec(),
        ),
        (
            String::from(".git/objects/info/alternates"),
            b"/elsewhere\n".to_vec(),
        ),
        (String::from(".git/objects/info/packs"), b"P x\n".to_vec()),
        (String::from(".git/later.pack"), pack[0].1.clone()),
        (
            String::from(".git/hooks/post-checkout"),
            b"#!/bin/sh\n".to_vec(),
        ),
        (String::from(".git/logs/HEAD"), Vec::new()),
        (String::from(".git/description"), Vec::new()),
        (String::from(".git/FETCH_HEAD"), Vec::new()),
        (
            String::from(".git/objects/pack/pack-0000000000000000000000000000000000000000.idx"),
            idx[0].1.clone(),
        ),
        (idx[0].0.clone(), bad_idx),
        (String::from("sub/.git/config"), b"[core]\n".to_vec()),
    ];
    for (path, data) in planted {
        let with = edit(&snapshot, &tpath(&path), Some(&data));
        let got = read_snapshot_git(tmp.path(), &with);
        assert!(got.is_err(), "{path}: {:?}", got.map(|g| g.files));
    }
}
