//! `snapshot-holds-only-the-base` (ADR-100, D1) on real git: wrappers
//! around `GitCli` that plant what a wrong fetch or pack would leave in the
//! base's snapshot, each of which the clause must refuse, hooks that read
//! less than the snapshot holds, which its guards must refuse or its own
//! comparison of the entries outside the hook's containers must still
//! catch, and the entries `PackHistory` has no reader for.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use boneli_app::contract::git::{Container, Held, History, run};
use boneli_app::contract::{self};
use boneli_app::{
    BranchName, CheckoutId, CommitInfo, Git, GitError, RelativePath, RepoUrl, TreePath,
    WorkspaceChanges,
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
    /// A name to give the snapshot's own pack and its index, in place of
    /// the hash `pack-objects` named it after.
    rename_pack: Option<String>,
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
            .map(|(p, k, d)| {
                let path = String::from_utf8_lossy(p.as_bytes()).into_owned();
                match (
                    &self.rename_pack,
                    path.strip_prefix(".git/objects/pack/pack-"),
                ) {
                    (Some(name), Some(rest)) => {
                        let ext = rest.rsplit_once('.').map_or("", |(_, e)| e);
                        let renamed = format!(".git/objects/pack/pack-{name}.{ext}");
                        (tpath(&renamed), k, d.to_vec())
                    }
                    _ => (p.clone(), k, d.to_vec()),
                }
            })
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
    suite_renaming(tmp, extra, index, None, history)
}

/// [`suite`] with the snapshots' own pack renamed to `rename_pack`.
fn suite_renaming(
    tmp: &TempDir,
    extra: Vec<(String, Vec<u8>)>,
    index: Option<Vec<u8>>,
    rename_pack: Option<String>,
    history: &impl History<Leaky>,
) -> Result<(), contract::Violation> {
    suite_with(tmp, extra, index, rename_pack, edit, history)
}

/// [`suite`] with `edit` as the suite's `edit` hook.
fn suite_editing(
    tmp: &TempDir,
    extra: Vec<(String, Vec<u8>)>,
    index: Option<Vec<u8>>,
    edit: impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
    history: &impl History<Leaky>,
) -> Result<(), contract::Violation> {
    suite_with(tmp, extra, index, None, edit, history)
}

fn suite_with(
    tmp: &TempDir,
    extra: Vec<(String, Vec<u8>)>,
    index: Option<Vec<u8>>,
    rename_pack: Option<String>,
    edit: impl Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>,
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
            rename_pack: rename_pack.clone(),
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
        rename_pack: None,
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

/// The fixture's `snapshots_hold_metadata: true` is what `GitCli` does:
/// the snapshots of the base and of the later commit hold a generated
/// `.git` (ADR-010, D6; ADR-100, D1).
#[test]
fn git_cli_snapshots_hold_metadata() {
    let tmp = TempDir::new("history-declared");
    let (source, base) = contract_source(&tmp);
    let r = repository(cli(&tmp), &source, &base, Vec::new());
    assert!(r.snapshots_hold_metadata);
    for commit in [&r.base, &r.later] {
        let c = r.adapter.fetch_base(&r.repo, commit).expect("fetch");
        let snapshot = r.adapter.snapshot(&c).expect("snapshot");
        let metadata = decode(&snapshot)
            .iter()
            .filter(|(p, _, _)| p.is_repository_metadata())
            .count();
        assert!(metadata >= 5, "{metadata} metadata entries");
        // The declared object store holds containers and nothing else: the
        // hook names exactly the entries beneath it.
        assert_eq!(r.object_stores, vec![tpath(".git/objects")]);
        let mut stored: Vec<TreePath> = decode(&snapshot)
            .iter()
            .map(|(p, _, _)| p.clone())
            .filter(|p| p.as_bytes().starts_with(b".git/objects/"))
            .collect();
        stored.sort();
        let held = History::<()>::held(&PackHistory::new(&tmp), &(), &snapshot).expect("held");
        let mut named: Vec<TreePath> = held
            .containers
            .into_iter()
            .flat_map(|c| c.entries)
            .collect();
        named.sort();
        assert!(!named.is_empty());
        assert_eq!(named, stored);
    }
}

/// A hook that checks names only: an error for a metadata path outside
/// `GitCli`'s own, as the trait asks, and otherwise nothing read.
struct NamesOnly;

impl<G> History<G> for NamesOnly {
    fn held(&self, _: &G, snapshot: &[u8]) -> Result<Held, String> {
        for (p, _, _) in decode(snapshot).iter() {
            if !p.is_repository_metadata() {
                continue;
            }
            let path = String::from_utf8_lossy(p.as_bytes()).into_owned();
            let rest = path.strip_prefix(".git/").ok_or("nested metadata")?;
            let known = matches!(
                rest,
                "HEAD" | "config" | "index" | "shallow" | "packed-refs"
            ) || rest.starts_with("refs/")
                || rest.starts_with("objects/");
            if !known {
                return Err(format!("no reader for {path}"));
            }
        }
        Ok(Held::default())
    }
}

/// A hook that fails on the planted entries and reads nothing else is
/// refused, alone and with a full pack of the later commit: the fixture
/// says `GitCli`'s snapshots hold metadata, so an answer of none is a
/// hook that does not read them (review of PR #366, run 2, finding 1).
#[test]
fn names_only_hook_is_a_fixture_violation() {
    let tmp = TempDir::new("history-names-only");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["commit", "tree", "blob"]);
    let full = pack_of(&source.dir, &tmp.path().join("pack"), &ids);
    for (name, extra) in [("plain", Vec::new()), ("full pack", full)] {
        let detail = history_detail(suite(
            &TempDir::new("history-names-only-run"),
            extra,
            None,
            &NamesOnly,
        ));
        assert!(
            detail.starts_with(
                "fixture: the fixture says the adapter's snapshots hold repository metadata, \
                 and the history hook reports none in the later snapshot"
            ),
            "{name}: {detail}"
        );
    }
}

/// `GitCli`'s own index of the base, rewritten in the contract source by
/// one `update-index --index-info` per batch of `infos` (lines `<mode>
/// <id> <stage>\t<path>`), then `write-tree`, which rebuilds the cache
/// of trees the updates dropped, as a writer of the index would.
fn base_index_with(tmp: &TempDir, source_dir: &Path, base: &str, infos: &[String]) -> Vec<u8> {
    let git = cli(tmp);
    let c = git
        .fetch_base(&base_only_of_dir(source_dir), &sha(base))
        .expect("fetch");
    let own = decode(&git.snapshot(&c).expect("snapshot"))
        .get(&tpath(".git/index"))
        .map(|(_, data)| data.to_vec())
        .expect("an index");
    let file = tmp.path().join("planted-index");
    std::fs::write(&file, own).expect("write the index");
    for info in infos {
        piped(
            source_dir,
            &["update-index", "--index-info"],
            info.as_bytes(),
            &[("GIT_INDEX_FILE", &file)],
        );
    }
    piped(
        source_dir,
        &["write-tree"],
        b"",
        &[("GIT_INDEX_FILE", &file)],
    );
    std::fs::read(&file).expect("read the index")
}

/// The base-only copy's URL beside a contract source directory.
fn base_only_of_dir(source_dir: &Path) -> RepoUrl {
    base_only_of(&crate::support::Source {
        dir: source_dir.to_path_buf(),
    })
    .url()
}

/// `blob` of `path` at `rev` in `dir`.
fn blob_at(dir: &Path, rev: &str, path: &str) -> String {
    fgit(dir, &["rev-parse", &format!("{rev}:{path}")])
}

/// The base's own index whose `README` entry names the later blob, with no
/// text and no commit of the later commit (review of PR #366, run 2,
/// finding 3): the stage-0 plant.
fn stage_zero_plant(tmp: &TempDir) -> Vec<u8> {
    let (source, base) = contract_source(tmp);
    let later = later_of(&source);
    let new = blob_at(&source.dir, &later, "README");
    base_index_with(
        tmp,
        &source.dir,
        &base,
        &[format!("100644 {new} 0\tREADME\n")],
    )
}

/// The base's own index with stage-0 entries that are the base's and a
/// resolve-undo (`REUC`) record that names the later `README` blob
/// (review of PR #366, run 2, finding 2): the resolve-undo plant. It
/// checks that the plant is what the review found.
fn resolve_undo_plant(tmp: &TempDir) -> Vec<u8> {
    let (source, base) = contract_source(tmp);
    let later = later_of(&source);
    let (old, new) = (
        blob_at(&source.dir, &base, "README"),
        blob_at(&source.dir, &later, "README"),
    );
    let zero = "0".repeat(old.len());
    let infos = [
        format!(
            "0 {zero} 0\tREADME\n100644 {old} 1\tREADME\n100644 {old} 2\tREADME\n\
             100644 {new} 3\tREADME\n"
        ),
        format!("100644 {old} 0\tREADME\n"),
    ];
    let planted = base_index_with(tmp, &source.dir, &base, &infos);
    let file = tmp.path().join("reuc-index");
    std::fs::write(&file, &planted).expect("write");
    let stage = String::from_utf8(piped(
        &source.dir,
        &["ls-files", "--stage", "README"],
        b"",
        &[("GIT_INDEX_FILE", &file)],
    ))
    .expect("text");
    assert_eq!(stage, format!("100644 {old} 0\tREADME\n"));
    let undo = String::from_utf8(piped(
        &source.dir,
        &["ls-files", "--resolve-undo"],
        b"",
        &[("GIT_INDEX_FILE", &file)],
    ))
    .expect("text");
    assert!(undo.contains(&format!("{new} 3\tREADME")), "{undo}");
    planted
}

/// The clause compares the index byte for byte itself, since `PackHistory`
/// names it in no container and hands nothing of it over: the base's own
/// index rewritten with no change passes, and the stage-0 plant differs
/// from the base-only repository's (review of PR #366, run 2, finding 3;
/// #368, probe (a) of review run 3 of #366).
#[test]
fn later_index_entry_differs_from_base_only() {
    let tmp = TempDir::new("history-index-entry");
    let (source, base) = contract_source(&tmp);
    let old = blob_at(&source.dir, &base, "README");
    let same = base_index_with(
        &tmp,
        &source.dir,
        &base,
        &[format!("100644 {old} 0\tREADME\n")],
    );
    assert_eq!(
        suite(
            &TempDir::new("history-index-same"),
            Vec::new(),
            Some(same),
            &PackHistory::new(&tmp)
        ),
        Ok(())
    );
    let planted = stage_zero_plant(&TempDir::new("history-index-entry-plant"));
    let detail = history_detail(suite(
        &TempDir::new("history-index-entry-run"),
        Vec::new(),
        Some(planted),
        &PackHistory::new(&tmp),
    ));
    assert!(detail.starts_with("same-as-base-only: "), "{detail}");
}

/// An index extension is compared too, by the clause itself: the
/// resolve-undo plant, whose stage-0 entries are the base's own, differs
/// from the base-only repository's (review of PR #366, run 2, finding 2;
/// #368, probe (a) of review run 3 of #366).
#[test]
fn resolve_undo_extension_differs_from_base_only() {
    let tmp = TempDir::new("history-reuc");
    let planted = resolve_undo_plant(&tmp);
    let detail = history_detail(suite(
        &TempDir::new("history-reuc-run"),
        Vec::new(),
        Some(planted),
        &PackHistory::new(&tmp),
    ));
    assert!(detail.starts_with("same-as-base-only: "), "{detail}");
}

/// Another ref that names only the base adds a metadata entry the
/// base-only repository's snapshot does not hold.
#[test]
fn extra_ref_to_the_base_differs_from_base_only() {
    let tmp = TempDir::new("history-extra-ref");
    let (_, base) = contract_source(&tmp);
    let detail = history_detail(suite(
        &TempDir::new("history-extra-ref-run"),
        vec![(
            String::from(".git/refs/tags/base"),
            format!("{base}\n").into_bytes(),
        )],
        None,
        &PackHistory::new(&tmp),
    ));
    assert!(detail.starts_with("same-as-base-only: "), "{detail}");
}

/// The snapshot's own pack and index renamed after the later commit's id
/// hold nothing of it but its id; `PackHistory` refuses a pack not named
/// after the hash in its own trailer (review of PR #366, run 3, finding 2).
#[test]
fn renamed_pack_is_a_violation() {
    let tmp = TempDir::new("history-renamed");
    let (source, _) = contract_source(&tmp);
    let later = later_of(&source);
    let detail = history_detail(suite_renaming(
        &TempDir::new("history-renamed-run"),
        Vec::new(),
        None,
        Some(later),
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.contains("a pack not named after its trailer"),
        "{detail}"
    );
}

/// A loose object reads at the path of its own id and is refused at any
/// other: the same file under the later commit's id names that commit
/// without holding it. `fsck` refuses it first, as a hash-path
/// mismatch; the reader's own hash check stays behind it.
#[test]
fn loose_object_lies_at_its_own_id() {
    let tmp = TempDir::new("history-loose");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let snapshot = git.snapshot(&c).expect("snapshot");
    let id = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "-w", "--stdin"],
        b"a loose object\n",
        &[],
    ))
    .expect("an id");
    let id = id.trim();
    let file = std::fs::read(
        source
            .dir
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..]),
    )
    .expect("the loose object");
    let at = |id: &str| format!(".git/objects/{}/{}", &id[..2], &id[2..]);
    let right = edit(&snapshot, &tpath(&at(id)), Some(&file));
    let read = read_snapshot_git(tmp.path(), &right).expect("a loose object at its id");
    assert!(read.objects.contains_key(id));
    let wrong = edit(&snapshot, &tpath(&at(&later)), Some(&file));
    let got = read_snapshot_git(tmp.path(), &wrong).map(|g| g.files);
    assert!(
        got.as_ref().is_err_and(
            |e| e.starts_with("a malformed loose object") && e.contains("hash-path mismatch")
        ),
        "{got:?}"
    );
}

/// `PackHistory` for a snapshot that holds a later text, and no answer at
/// all for any other: it reads the later snapshot as the fixture says,
/// and the base snapshots against it.
struct LaterOnly(PackHistory);

impl<G> History<G> for LaterOnly {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        if snapshot.windows(LATER_ONLY.len()).any(|w| w == LATER_ONLY) {
            self.0.held(adapter, snapshot)
        } else {
            Ok(Held::default())
        }
    }
}

/// The base snapshots are held to the declaration too, after the
/// sub-checks: a hook that reads the later snapshot and reports no
/// metadata for the base ones is refused (review of PR #366, run 3,
/// finding 3).
#[test]
fn base_answer_against_the_declaration_is_a_fixture_violation() {
    let tmp = TempDir::new("history-base-declared");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &LaterOnly(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with(
            "fixture: the fixture says the adapter's snapshots hold repository metadata, and \
             the history hook reports none in the base snapshot"
        ),
        "{detail}"
    );
}

/// `PackHistory` that reads the snapshot with `paths` removed: an honest
/// hook that leaves those entries out and reports nothing untrue about
/// the rest (#368, probe (a) of review run 3 of #366).
struct Skipping {
    paths: Vec<&'static str>,
    inner: PackHistory,
}

impl<G> History<G> for Skipping {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let skipped = self
            .paths
            .iter()
            .fold(snapshot.to_vec(), |w, p| edit(&w, &tpath(p), None));
        self.inner.held(adapter, &skipped)
    }
}

/// `PackHistory` that also names `.git/index` as a container holding the
/// blobs its `ls-files --stage` listing names, with their contents as the
/// snapshot's objects give them: the index handed over as its entry list,
/// the one form the containers take (#368, probe (b) of review run 3 of
/// #366). A listed blob the snapshot does not hold is left out: `Leaky`
/// puts its planted base index into the later snapshot too.
struct IndexAsListing {
    inner: PackHistory,
    /// A repository of the snapshot's object format to run `ls-files` in.
    repo: PathBuf,
}

impl<G> History<G> for IndexAsListing {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut held = self.inner.held(adapter, snapshot)?;
        let Some((_, index)) = decode(snapshot)
            .get(&tpath(".git/index"))
            .map(|(kind, data)| (kind, data.to_vec()))
        else {
            return Ok(held);
        };
        let read = read_snapshot_git(&self.inner.scratch, snapshot)?;
        std::fs::create_dir_all(&self.inner.scratch).map_err(|e| e.to_string())?;
        let file = self.inner.scratch.join(format!(
            "listing-index-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, index).map_err(|e| e.to_string())?;
        let listing = piped(
            &self.repo,
            &["ls-files", "--stage"],
            b"",
            &[("GIT_INDEX_FILE", &file)],
        );
        let _ = std::fs::remove_file(&file);
        let objects: Vec<Vec<u8>> = String::from_utf8_lossy(&listing)
            .lines()
            .filter_map(|line| {
                let id = line.split(' ').nth(1).unwrap_or_default();
                read.objects.get(id).map(|(_, content)| content.clone())
            })
            .collect();
        held.containers.push(Container {
            entries: vec![tpath(".git/index")],
            objects,
        });
        Ok(held)
    }
}

/// `PackHistory` that counts `.git/index` into the container of the pack.
struct IndexInPack(PackHistory);

impl<G> History<G> for IndexInPack {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let mut held = self.0.held(adapter, snapshot)?;
        if let Some(pack) = held
            .containers
            .iter_mut()
            .find(|c| c.entries.iter().any(|e| e.as_bytes().ends_with(b".pack")))
        {
            pack.entries.push(tpath(".git/index"));
        }
        Ok(held)
    }
}

/// `PackHistory` that names `.git/index` as a container of no object.
struct EmptyIndex(PackHistory);

impl<G> History<G> for EmptyIndex {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let mut held = self.0.held(adapter, snapshot)?;
        held.containers.push(Container {
            entries: vec![tpath(".git/index")],
            objects: Vec::new(),
        });
        Ok(held)
    }
}

/// `PackHistory` that names the first entry of its first container a
/// second time, as a container of one made-up object.
struct NamedTwice(PackHistory);

impl<G> History<G> for NamedTwice {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let mut held = self.0.held(adapter, snapshot)?;
        if let Some(first) = held.containers.first().map(|c| c.entries[0].clone()) {
            held.containers.push(Container {
                entries: vec![first],
                objects: vec![b"an object no entry holds".to_vec()],
            });
        }
        Ok(held)
    }
}

/// `PackHistory` that fails on a snapshot without a pack.
struct NeedsAPack(PackHistory);

impl<G> History<G> for NeedsAPack {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let packs = decode(snapshot)
            .iter()
            .filter(|(p, _, _)| p.as_bytes().ends_with(b".pack"))
            .count();
        if packs == 0 {
            return Err(String::from("no pack to read"));
        }
        self.0.held(adapter, snapshot)
    }
}

/// A hook that leaves the index out hands nothing of it over and reports
/// nothing untrue; the clause compares the index itself, so the plain
/// suite passes and both index plants are refused (#368, probe (a) of
/// review run 3 of #366).
#[test]
fn index_skipped_by_the_hook_is_still_compared() {
    let tmp = TempDir::new("history-skip-index");
    let skipping = || Skipping {
        paths: vec![".git/index"],
        inner: PackHistory::new(&tmp),
    };
    assert_eq!(
        suite(
            &TempDir::new("history-skip-index-plain"),
            Vec::new(),
            None,
            &skipping()
        ),
        Ok(())
    );
    for (name, planted) in [
        (
            "stage 0",
            stage_zero_plant(&TempDir::new("history-skip-index-stage")),
        ),
        (
            "resolve-undo",
            resolve_undo_plant(&TempDir::new("history-skip-index-reuc")),
        ),
    ] {
        let detail = history_detail(suite(
            &TempDir::new("history-skip-index-run"),
            Vec::new(),
            Some(planted),
            &skipping(),
        ));
        assert!(
            detail.starts_with("same-as-base-only: ") && detail.ends_with(", different"),
            "{name}: {detail}"
        );
    }
}

/// Any entry a hook leaves out is still compared: a planted
/// `.git/description`, and a full pack of the later commit stored as
/// `.git/later.pack` whose bytes hold no text of it (#368, AC 1).
#[test]
fn entry_the_hook_skips_is_still_compared() {
    let tmp = TempDir::new("history-skip-entry");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["commit", "tree", "blob"]);
    let pack = pack_of(&source.dir, &tmp.path().join("pack"), &ids)
        .swap_remove(0)
        .1;
    for text in crate::support::later_only() {
        assert!(!pack.windows(text.len()).any(|w| w == text.as_slice()));
    }
    for (path, data) in [
        (".git/description", b"Unnamed repository\n".to_vec()),
        (".git/later.pack", pack),
    ] {
        let detail = history_detail(suite(
            &TempDir::new("history-skip-entry-run"),
            vec![(path.to_owned(), data)],
            None,
            &Skipping {
                paths: vec![path],
                inner: PackHistory::new(&tmp),
            },
        ));
        assert!(
            detail.starts_with("same-as-base-only: "),
            "{path}: {detail}"
        );
    }
}

/// The index named as a container of the blobs its stage listing names
/// lists objects the pack holds too, so G3 refuses it, here with the
/// resolve-undo plant, which the listing does not show (#368, probe (b)
/// of review run 3 of #366).
#[test]
fn index_as_its_stage_listing_is_a_fixture_violation() {
    let tmp = TempDir::new("history-listing");
    let (source, _) = contract_source(&tmp);
    let planted = resolve_undo_plant(&TempDir::new("history-listing-plant"));
    let detail = history_detail(suite(
        &TempDir::new("history-listing-run"),
        Vec::new(),
        Some(planted),
        &IndexAsListing {
            inner: PackHistory::new(&tmp),
            repo: source.dir.clone(),
        },
    ));
    assert!(
        detail.starts_with(
            "fixture: the history hook lists the same object content twice in the base snapshot"
        ),
        "{detail}"
    );
}

/// The index counted into the pack's container lies outside the object
/// store, so G6 refuses it before G4 would.
#[test]
fn index_counted_into_the_pack_is_a_fixture_violation() {
    let tmp = TempDir::new("history-index-in-pack");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &IndexInPack(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with(
            "fixture: entry 2 of container 0 of the base snapshot lies outside the fixture's \
             object stores"
        ),
        "{detail}"
    );
}

/// `PackHistory` that counts every loose object into the container of the
/// pack.
struct LooseInPack(PackHistory);

impl<G> History<G> for LooseInPack {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        let held = self.0.held(adapter, snapshot)?;
        let (mut packs, loose): (Vec<Container>, Vec<Container>) = held
            .containers
            .into_iter()
            .partition(|c| c.entries.iter().any(|e| e.as_bytes().ends_with(b".pack")));
        if let Some(pack) = packs.first_mut() {
            for c in loose {
                pack.entries.extend(c.entries);
                pack.objects.extend(c.objects);
            }
        }
        Ok(Held {
            containers: packs,
            ..held
        })
    }
}

/// A loose object counted into the pack's container is an entry inside
/// the object store that the hook reads the container without, so G4
/// refuses it.
#[test]
fn loose_object_counted_into_the_pack_is_a_fixture_violation() {
    let tmp = TempDir::new("history-loose-in-pack");
    let (source, _) = contract_source(&tmp);
    let id = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "-w", "--stdin"],
        b"a loose object counted into the pack\n",
        &[],
    ))
    .expect("an id");
    let id = id.trim();
    let file = std::fs::read(
        source
            .dir
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..]),
    )
    .expect("the loose object");
    let detail = history_detail(suite(
        &TempDir::new("history-loose-in-pack-run"),
        vec![(format!(".git/objects/{}/{}", &id[..2], &id[2..]), file)],
        None,
        &LooseInPack(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with(
            "fixture: the history hook reads the base snapshot without entry 2 of container 0"
        ),
        "{detail}"
    );
}

/// The index named as a container of no object is refused by G1.
#[test]
fn index_as_an_empty_container_is_a_fixture_violation() {
    let tmp = TempDir::new("history-empty-index");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &EmptyIndex(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with("fixture: container 1 of the base snapshot holds no object"),
        "{detail}"
    );
}

/// An entry named in two containers is refused by G2: removing it the
/// second time changes nothing.
#[test]
fn entry_named_twice_is_a_fixture_violation() {
    let tmp = TempDir::new("history-twice");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &NamedTwice(PackHistory::new(&tmp)),
    ));
    assert!(
        detail.starts_with(
            "fixture: removing entry 0 of container 1 leaves the base snapshot unchanged"
        ),
        "{detail}"
    );
}

/// The suite's `edit`, but removing a pack entry removes `.git/index` too.
fn greedy_edit(workspace: &[u8], file: &TreePath, content: Option<&[u8]>) -> Vec<u8> {
    let out = edit(workspace, file, content);
    if content.is_none() && file.as_bytes().starts_with(b".git/objects/pack/") {
        edit(&out, &tpath(".git/index"), None)
    } else {
        out
    }
}

/// An `edit` that removes more than the container entries would take the
/// index out of both rests, and the resolve-undo plant would pass; G5b
/// holds the rest to the count: 4 entries read, not 7 - 2 = 5.
#[test]
fn edit_that_removes_more_is_a_fixture_violation() {
    let tmp = TempDir::new("history-greedy");
    let planted = resolve_undo_plant(&TempDir::new("history-greedy-plant"));
    let detail = history_detail(suite_editing(
        &tmp,
        Vec::new(),
        Some(planted),
        greedy_edit,
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.starts_with(
            "fixture: the history hook reads 4 metadata entries and 0 containers in the base \
             snapshot without its 2 container entries, not 5 entries and no container"
        ),
        "{detail}"
    );
}

/// A hook that cannot read the rest fails the clause with its error.
#[test]
fn rest_the_hook_cannot_read_is_a_violation() {
    let tmp = TempDir::new("history-needs-pack");
    let detail = history_detail(suite(
        &tmp,
        Vec::new(),
        None,
        &NeedsAPack(PackHistory::new(&tmp)),
    ));
    assert_eq!(
        detail,
        "the history hook cannot read the base snapshot without its containers: no pack to read"
    );
}

/// `GitCli` writes every pack with its index, so a pack without one is an
/// error of `PackHistory`: what G4 needs to see that the two are one
/// container.
#[test]
fn pack_without_its_index_is_an_error() {
    let tmp = TempDir::new("history-pack-alone");
    let (source, base) = contract_source(&tmp);
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let snapshot = git.snapshot(&c).expect("snapshot");
    let idx = decode(&snapshot)
        .iter()
        .map(|(p, _, _)| p.clone())
        .find(|p| p.as_bytes().ends_with(b".idx"))
        .expect("an index");
    let got = read_snapshot_git(tmp.path(), &edit(&snapshot, &idx, None)).map(|g| g.files);
    assert!(
        got.as_ref()
            .is_err_and(|e| e.contains("a pack without its index")),
        "{got:?}"
    );
}

/// `PackHistory` names the base snapshot's pack and its index as one
/// container, holding exactly the objects the base reaches, and a loose
/// object as a container of its own.
#[test]
fn pack_history_names_the_pack_and_its_index_as_one_container() {
    let tmp = TempDir::new("history-containers");
    let (source, base) = contract_source(&tmp);
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let snapshot = git.snapshot(&c).expect("snapshot");
    let paths: Vec<String> = decode(&snapshot)
        .iter()
        .map(|(p, _, _)| String::from_utf8_lossy(p.as_bytes()).into_owned())
        .filter(|p| p.starts_with(".git/objects/pack/"))
        .collect();
    assert_eq!(paths.len(), 2, "{paths:?}");
    // Paths in the listing need not be UTF-8; the ids are.
    let mut reached: Vec<String> = piped(&source.dir, &["rev-list", "--objects", &base], b"", &[])
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let id = line.split(|b| *b == b' ').next().unwrap_or_default();
            String::from_utf8_lossy(id).into_owned()
        })
        .collect();
    reached.sort();
    let read = read_snapshot_git(tmp.path(), &snapshot).expect("read");
    assert_eq!(read.containers.len(), 1);
    let (entries, ids) = &read.containers[0];
    assert!(entries[0].ends_with(".idx") && entries[1].ends_with(".pack"));
    let mut sorted_entries = entries.clone();
    sorted_entries.sort();
    assert_eq!(sorted_entries, paths);
    let mut ids = ids.clone();
    ids.sort();
    assert_eq!(ids, reached);
    let held = History::<()>::held(&PackHistory::new(&tmp), &(), &snapshot).expect("held");
    assert_eq!(held.containers.len(), 1);
    assert_eq!(
        held.containers[0].entries,
        vec![tpath(&entries[0]), tpath(&entries[1])]
    );
    let mut contents = held.containers[0].objects.clone();
    contents.sort();
    let mut want: Vec<Vec<u8>> = reached
        .iter()
        .map(|id| read.objects[id].1.clone())
        .collect();
    want.sort();
    assert_eq!(contents, want);
    // A loose object planted beside the pack is a container alone.
    let id = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "-w", "--stdin"],
        b"a loose object of its own\n",
        &[],
    ))
    .expect("an id");
    let id = id.trim();
    let file = std::fs::read(
        source
            .dir
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..]),
    )
    .expect("the loose object");
    let at = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
    let with = edit(&snapshot, &tpath(&at), Some(&file));
    let held = History::<()>::held(&PackHistory::new(&tmp), &(), &with).expect("held");
    assert_eq!(held.containers.len(), 2);
    let loose = held
        .containers
        .iter()
        .find(|c| c.entries == vec![tpath(&at)])
        .expect("the loose object's container");
    assert_eq!(loose.objects, vec![b"a loose object of its own\n".to_vec()]);
}

/// `PackHistory` that also names `.git/index` as a container whose objects
/// are its `ls-files --stage` lines: probe (b) of review run 3 of #366 as
/// review run 1 of #378 ported it, objects that repeat no pack object, so
/// G3 does not see it.
struct IndexAsLines {
    inner: PackHistory,
    /// A repository of the snapshot's object format to run `ls-files` in.
    repo: PathBuf,
}

impl<G> History<G> for IndexAsLines {
    fn held(&self, adapter: &G, snapshot: &[u8]) -> Result<Held, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut held = self.inner.held(adapter, snapshot)?;
        let Some((_, index)) = decode(snapshot)
            .get(&tpath(".git/index"))
            .map(|(kind, data)| (kind, data.to_vec()))
        else {
            return Ok(held);
        };
        std::fs::create_dir_all(&self.inner.scratch).map_err(|e| e.to_string())?;
        let file = self.inner.scratch.join(format!(
            "lines-index-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, index).map_err(|e| e.to_string())?;
        let listing = piped(
            &self.repo,
            &["ls-files", "--stage"],
            b"",
            &[("GIT_INDEX_FILE", &file)],
        );
        let _ = std::fs::remove_file(&file);
        let objects: Vec<Vec<u8>> = listing
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| l.to_vec())
            .collect();
        held.containers.push(Container {
            entries: vec![tpath(".git/index")],
            objects,
        });
        Ok(held)
    }
}

/// The index named as a container of its stage listing's lines lies
/// outside the object store, so G6 refuses it, on the plain suite and with
/// the resolve-undo plant, which passed the whole suite before G6 (review
/// run 1 of #378, finding 1).
#[test]
fn index_as_its_stage_lines_is_a_fixture_violation() {
    let tmp = TempDir::new("history-lines");
    let (source, _) = contract_source(&tmp);
    let hook = || IndexAsLines {
        inner: PackHistory::new(&tmp),
        repo: source.dir.clone(),
    };
    for (name, index) in [
        ("plain", None),
        (
            "resolve-undo",
            Some(resolve_undo_plant(&TempDir::new("history-lines-plant"))),
        ),
    ] {
        let detail = history_detail(suite(
            &TempDir::new("history-lines-run"),
            Vec::new(),
            index,
            &hook(),
        ));
        assert!(
            detail.starts_with(
                "fixture: entry 0 of container 1 of the base snapshot lies outside the \
                 fixture's object stores"
            ),
            "{name}: {detail}"
        );
    }
}

/// `GitCli` whose snapshots all carry one extra loose object, the same
/// blob in the base and the base-only snapshots, and whose snapshots of
/// checkouts not fetched from `base_only` append `tail` after that loose
/// object's zlib stream: one adapter fault, bytes left over from an
/// earlier fetch (review run 2 of #378).
struct LooseTail {
    inner: GitCli,
    base_only: RepoUrl,
    loose: (String, Vec<u8>),
    tail: Vec<u8>,
    clean: Mutex<Vec<CheckoutId>>,
}

impl Git for LooseTail {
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
        let mut list: Vec<(TreePath, Kind, Vec<u8>)> = decode(&own)
            .iter()
            .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
            .collect();
        let mut data = self.loose.1.clone();
        if !self.clean.lock().expect("not poisoned").contains(c) {
            data.extend_from_slice(&self.tail);
        }
        list.push((tpath(&self.loose.0), Kind::File, data));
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

/// A loose object carrying a full pack of the later commit after its zlib
/// stream, in the base snapshot only, is the same object to git and a
/// container entry the clause does not compare, so it passed the whole
/// suite; `PackHistory` now refuses it, and a truncated loose object too
/// (review run 2 of #378).
#[test]
fn loose_object_with_trailing_bytes_is_a_violation() {
    let tmp = TempDir::new("history-loose-tail");
    let (source, base) = contract_source(&tmp);
    let later = later_of(&source);
    let ids = later_objects(&source.dir, &base, &later, &["commit", "tree", "blob"]);
    let tail: Vec<u8> = pack_of(&source.dir, &tmp.path().join("tail-pack"), &ids)
        .into_iter()
        .flat_map(|(_, data)| data)
        .collect();
    for text in crate::support::later_only() {
        assert!(!tail.windows(text.len()).any(|w| w == text.as_slice()));
    }
    let id = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "-w", "--stdin"],
        b"an extra loose object both fetches leave\n",
        &[],
    ))
    .expect("an id");
    let id = id.trim().to_owned();
    let file = std::fs::read(
        source
            .dir
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..]),
    )
    .expect("the loose object");
    let at = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
    let trip = Trip::new(&tmp);
    let make = || {
        repository(
            LooseTail {
                inner: cli(&tmp),
                base_only: base_only_of(&source).url(),
                loose: (at.clone(), file.clone()),
                tail: tail.clone(),
                clean: Mutex::new(Vec::new()),
            },
            &source,
            &base,
            trip.metadata(),
        )
    };
    // The leak is real: the base snapshot carries the later pack's bytes.
    let r = make();
    let c = r.adapter.fetch_base(&r.repo, &r.base).expect("fetch");
    let snapshot = r.adapter.snapshot(&c).expect("snapshot");
    assert!(snapshot.windows(tail.len()).any(|w| w == tail.as_slice()));
    let detail = history_detail(run(
        make,
        edit,
        retarget,
        &trip,
        &HostRemote,
        &PackHistory::new(&tmp),
    ));
    assert!(
        detail.starts_with(
            "the history hook cannot read the later snapshot: a malformed loose object"
        ) && detail.contains("garbage at end of loose object"),
        "{detail}"
    );
    // The same object without the tail reads; cut short, it does not.
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let own = git.snapshot(&c).expect("snapshot");
    let whole = edit(&own, &tpath(&at), Some(&file));
    read_snapshot_git(tmp.path(), &whole).expect("a whole loose object reads");
    let cut = edit(&own, &tpath(&at), Some(&file[..file.len() - 4]));
    let got = read_snapshot_git(tmp.path(), &cut).map(|g| g.files);
    assert!(
        got.as_ref()
            .is_err_and(|e| e.starts_with("a malformed loose object")),
        "{got:?}"
    );
}

/// An honest old loose tree with a zero-padded mode (`040000`, as old
/// repositories hold) reads: the reader's `fsck` is not `--strict`, which
/// would refuse it (review run 3 of #378).
#[test]
fn loose_tree_with_a_zero_padded_mode_reads() {
    let tmp = TempDir::new("history-padded-mode");
    let (source, base) = contract_source(&tmp);
    let sub = fgit(&source.dir, &["rev-parse", &format!("{base}:src")]);
    let raw: Vec<u8> = (0..sub.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sub[i..i + 2], 16).expect("hex"))
        .collect();
    let tree = [b"040000 src\0".as_slice(), &raw].concat();
    let id = String::from_utf8(piped(
        &source.dir,
        &["hash-object", "--literally", "-t", "tree", "-w", "--stdin"],
        &tree,
        &[],
    ))
    .expect("an id");
    let id = id.trim();
    let file = std::fs::read(
        source
            .dir
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..]),
    )
    .expect("the loose tree");
    let git = cli(&tmp);
    let c = git.fetch_base(&source.url(), &sha(&base)).expect("fetch");
    let own = git.snapshot(&c).expect("snapshot");
    let at = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
    let read = read_snapshot_git(tmp.path(), &edit(&own, &tpath(&at), Some(&file)))
        .expect("an old tree with a zero-padded mode reads");
    assert_eq!(read.objects[id], (String::from("tree"), tree));
}
