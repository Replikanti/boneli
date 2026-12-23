//! [`MemoryGit`]: the `Git` port in memory, and its snapshot and diff
//! formats.
//!
//! A snapshot is a packed tree: for every file in path order, the path and
//! the content, each as its length in 8 big-endian bytes followed by the
//! bytes. A diff is a list of changes in path order: the path, then `1` and
//! the new content, or `0` for a removed file. The formats are this
//! adapter's own; the real adapter (#30) has its own. Unpacking checks
//! every length against what is left and every path against the tree path
//! rule ([`TreePath`]), so a workspace from the sandbox cannot name a path
//! outside the tree, and a path the citation rule refuses (a backslash, a
//! blank name, a name that is not UTF-8) is carried like any other
//! (ADR-018). Repository metadata ([`TreePath::is_repository_metadata`]) is
//! not content: `diff` drops it from the workspace and `apply` refuses a
//! diff that writes or removes it, as `git apply` refuses an invalid path
//! (ADR-010, D1).
//!
//! `push` (ADR-014, D1) records a commit of the checkout's tree with its
//! base as the only parent and creates the branch; its commit ids are
//! `0...0<n>` in hex from a counter, as long as the base's id, so a run
//! replays to the same ids. A branch that exists is `BranchExists`, and a
//! pushed commit can be fetched like a fixed one.
//!
//! `patch_between` (ADR-023, D4) is [`tree_patch`] of the two checkouts'
//! trees: every side a `File`, no base links. `changes_between` (ADR-079,
//! D3) is [`tree_changes`] of two unpacked workspaces, repository metadata
//! included; this adapter has no node cap.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    BranchName, CheckoutId, CommitInfo, Git, GitError, RelativePath, RepoUrl, TreeFiles, TreePath,
    WorkspaceChanges,
};
use boneli_domain::{Change, CommitSha, Entry, EntryKind, Patch, UnreadablePath};

use crate::lock;

/// A tree: every file's content by path.
pub type Tree = BTreeMap<TreePath, Vec<u8>>;

/// One commit a [`MemoryGit`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCommit {
    /// The repository.
    pub repo: RepoUrl,
    /// The commit.
    pub sha: CommitSha,
    /// Its tree.
    pub files: Tree,
}

fn put_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u64).to_be_bytes());
    out.extend_from_slice(field);
}

/// Reads length-prefixed fields; every read checks what is left.
struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    fn bytes(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        if self.rest.len() < n {
            return Err(format!(
                "{what}: {n} bytes wanted, {} left",
                self.rest.len()
            ));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn field(&mut self, what: &str) -> Result<&'a [u8], String> {
        let mut length = [0u8; 8];
        length.copy_from_slice(self.bytes(8, what)?);
        let n = usize::try_from(u64::from_be_bytes(length))
            .map_err(|_| format!("{what}: the length does not fit in memory"))?;
        self.bytes(n, what)
    }

    fn path(&mut self) -> Result<TreePath, String> {
        let raw = self.field("path")?;
        TreePath::parse(raw)
            .map_err(|problem| format!("path \"{}\": {problem:?}", raw.escape_ascii()))
    }
}

/// Packs a tree into this adapter's snapshot format.
pub fn pack_tree(tree: &Tree) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, content) in tree {
        put_field(&mut out, path.as_bytes());
        put_field(&mut out, content);
    }
    out
}

/// Unpacks a workspace in this adapter's snapshot format. A path given
/// twice, a path the tree path rule rejects or a truncated field is an
/// error.
pub fn unpack_tree(packed: &[u8]) -> Result<Tree, String> {
    let mut fields = Fields { rest: packed };
    let mut tree = Tree::new();
    while !fields.rest.is_empty() {
        let path = fields.path()?;
        let content = fields.field("content")?.to_vec();
        if tree.contains_key(&path) {
            return Err(format!("path {path:?} given twice"));
        }
        tree.insert(path, content);
    }
    Ok(tree)
}

/// The changes from `from` to `to`, in path order: `Some` is the new
/// content, `None` a removed file.
fn changes(from: &Tree, to: &Tree) -> Vec<(TreePath, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for (path, content) in to {
        if from.get(path) != Some(content) {
            out.push((path.clone(), Some(content.clone())));
        }
    }
    for path in from.keys() {
        if !to.contains_key(path) {
            out.push((path.clone(), None));
        }
    }
    out.sort();
    out
}

/// Packs changes into this adapter's diff format: for each, in the order
/// given, the path, then `1` and the new content, or `0` for a removal.
pub fn pack_diff(changes: &[(TreePath, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, content) in changes {
        put_field(&mut out, path.as_bytes());
        match content {
            Some(content) => {
                out.push(1);
                put_field(&mut out, content);
            }
            None => out.push(0),
        }
    }
    out
}

fn apply_diff(tree: &Tree, diff: &[u8]) -> Result<Tree, String> {
    let mut fields = Fields { rest: diff };
    let mut tree = tree.clone();
    while !fields.rest.is_empty() {
        let path = fields.path()?;
        if path.is_repository_metadata() {
            return Err(format!("{path:?} is repository metadata, not content"));
        }
        match fields.bytes(1, "change")? {
            [1] => {
                tree.insert(path, fields.field("content")?.to_vec());
            }
            [0] => {
                if tree.remove(&path).is_none() {
                    return Err(format!("removes {path:?}, which does not exist"));
                }
            }
            other => return Err(format!("unknown change {other:?}")),
        }
    }
    Ok(tree)
}

/// The patch policy's input from `base` to `after` (ADR-023, D4): a merge
/// join of the two trees in path order. Every side is a `File`, because
/// this adapter has no modes, symlinks or gitlinks, so `base_links` is
/// empty. The first changed path that is not UTF-8 is an
/// [`UnreadablePath`].
pub fn tree_patch(base: &Tree, after: &Tree) -> Result<Patch, UnreadablePath> {
    let file = |data: &Vec<u8>| Entry {
        kind: EntryKind::File,
        data: data.clone(),
    };
    let mut left = base.iter().peekable();
    let mut right = after.iter().peekable();
    let mut changes = Vec::new();
    loop {
        let (path, before, now) = match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some((b, _)), a) if a.is_none_or(|(a, _)| b < a) => {
                let Some((path, data)) = left.next() else {
                    break;
                };
                (path, Some(file(data)), None)
            }
            (b, Some((a, _))) if b.is_none_or(|(b, _)| a < b) => {
                let Some((path, data)) = right.next() else {
                    break;
                };
                (path, None, Some(file(data)))
            }
            _ => {
                let (Some((path, was)), Some((_, data))) = (left.next(), right.next()) else {
                    break;
                };
                if was == data {
                    continue;
                }
                (path, Some(file(was)), Some(file(data)))
            }
        };
        let index = changes.len();
        let path =
            std::str::from_utf8(path.as_bytes()).map_err(|_| UnreadablePath::Change { index })?;
        changes.push(Change {
            path: path.to_owned(),
            before,
            after: now,
        });
    }
    Ok(Patch {
        changes,
        base_links: Vec::new(),
    })
}

/// What differs from `from` to `to` (ADR-079, D3): a merge join of the two
/// trees in path order, so each list is ascending. Every entry of a memory
/// tree is a file, so a path in both differs only in its bytes and no
/// added path is a symlink: `added_links` stays empty (ADR-121).
pub fn tree_changes(from: &Tree, to: &Tree) -> WorkspaceChanges {
    let mut changes = WorkspaceChanges::default();
    let mut left = from.iter().peekable();
    let mut right = to.iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some((a, _)), b) if b.is_none_or(|(b, _)| a < b) => {
                changes.removed.extend(left.next().map(|(p, _)| p.clone()));
            }
            (a, Some((b, _))) if a.is_none_or(|(a, _)| b < a) => {
                changes.added.extend(right.next().map(|(p, _)| p.clone()));
            }
            _ => {
                if let (Some((path, was)), Some((_, now))) = (left.next(), right.next())
                    && was != now
                {
                    changes.changed.push(path.clone());
                }
            }
        }
    }
    changes
}

/// A checkout: the repository and base commit it came from, and its tree.
#[derive(Clone, Debug)]
struct Checkout {
    repo: RepoUrl,
    base: CommitSha,
    tree: Tree,
}

/// A pushed commit: its tree and parents.
#[derive(Clone, Debug)]
struct Pushed {
    tree: Tree,
    parents: Vec<CommitSha>,
}

#[derive(Debug, Default)]
struct State {
    /// The number of the next checkout, starting at 1; never reused.
    next: u64,
    checkouts: BTreeMap<CheckoutId, Checkout>,
    /// The number of pushes so far; the next commit id comes from it.
    pushes: u64,
    pushed: BTreeMap<(RepoUrl, CommitSha), Pushed>,
    branches: BTreeMap<(RepoUrl, BranchName), CommitSha>,
}

/// A `Git` over fixed commits and the commits pushed to it. Checkouts are
/// `checkout-<n>` from a counter starting at 1; applying a diff makes a
/// new checkout and leaves the old one as it was.
#[derive(Debug, Default)]
pub struct MemoryGit {
    commits: BTreeMap<(RepoUrl, CommitSha), Tree>,
    state: Mutex<State>,
}

impl MemoryGit {
    /// A git adapter that holds these commits; of two with the same
    /// repository and SHA, the later one counts.
    pub fn new(commits: Vec<GitCommit>) -> MemoryGit {
        MemoryGit {
            commits: commits
                .into_iter()
                .map(|c| ((c.repo, c.sha), c.files))
                .collect(),
            state: Mutex::new(State {
                next: 1,
                ..State::default()
            }),
        }
    }

    fn checkout(&self, checkout: Checkout) -> CheckoutId {
        let mut state = lock(&self.state);
        let n = state.next;
        state.next = n.saturating_add(1);
        let id = CheckoutId::new(format!("checkout-{n}"));
        state.checkouts.insert(id.clone(), checkout);
        id
    }

    fn get(&self, checkout: &CheckoutId) -> Result<Checkout, GitError> {
        lock(&self.state)
            .checkouts
            .get(checkout)
            .cloned()
            .ok_or(GitError::UnknownCheckout)
    }

    fn tree(&self, checkout: &CheckoutId) -> Result<Tree, GitError> {
        self.get(checkout).map(|c| c.tree)
    }

    /// The tip of `branch` in `repo` and its parents, or `None` when no
    /// push created it: what a remote would show, for the `Remote` hook of
    /// the `Git` suite.
    pub fn branch(
        &self,
        repo: &RepoUrl,
        branch: &BranchName,
    ) -> Option<(CommitSha, Vec<CommitSha>)> {
        let state = lock(&self.state);
        let tip = state.branches.get(&(repo.clone(), branch.clone()))?;
        let parents = state
            .pushed
            .get(&(repo.clone(), tip.clone()))
            .map(|p| p.parents.clone())
            .unwrap_or_default();
        Some((tip.clone(), parents))
    }
}

fn failed(detail: String) -> GitError {
    GitError::Failed { detail }
}

impl Git for MemoryGit {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        let key = (repo.clone(), base.clone());
        let (tree, known) = {
            let state = lock(&self.state);
            let tree = self
                .commits
                .get(&key)
                .or_else(|| state.pushed.get(&key).map(|p| &p.tree))
                .cloned();
            let known = self.commits.keys().any(|(r, _)| r == repo)
                || state.pushed.keys().any(|(r, _)| r == repo);
            (tree, known)
        };
        match tree {
            Some(tree) => Ok(self.checkout(Checkout {
                repo: repo.clone(),
                base: base.clone(),
                tree,
            })),
            None if known => Err(GitError::UnknownCommit),
            None => Err(failed(format!("unknown repository {:?}", repo.as_str()))),
        }
    }

    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        Ok(self.tree(checkout)?.get(&TreePath::from(path)).cloned())
    }

    fn files(&self, checkout: &CheckoutId) -> Result<TreeFiles, GitError> {
        // Every entry of a memory tree is a file; the tree's order is the
        // paths' byte order. A path the citation rule refuses is an other
        // entry.
        let mut listed = TreeFiles::default();
        for path in self.tree(checkout)?.keys() {
            match path.citable() {
                Ok(file) => listed.files.push(file),
                Err(_) => listed.others.push(path.clone()),
            }
        }
        Ok(listed)
    }

    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let from = self.get(checkout)?;
        let mut tree = from.tree.clone();
        for (n, (path, bytes)) in files.iter().enumerate() {
            let at = TreePath::from(path);
            let raw = at.as_bytes();
            if at.is_repository_metadata() {
                return Err(failed(format!(
                    "file {n}: {:?} is repository metadata",
                    path.as_str()
                )));
            }
            // Every entry of a memory tree is a file: one at a proper
            // ancestor makes the path lie beneath a file, one beneath the
            // path makes it a directory.
            let beneath_file = raw
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'/')
                .any(|(i, _)| TreePath::parse(&raw[..i]).is_ok_and(|p| tree.contains_key(&p)));
            let directory = tree.keys().any(|k| {
                let k = k.as_bytes();
                k.len() > raw.len() && k.starts_with(raw) && k[raw.len()] == b'/'
            });
            if beneath_file || directory {
                return Err(failed(format!(
                    "file {n}: {:?} lies beneath a file or is a directory",
                    path.as_str()
                )));
            }
            tree.insert(at, bytes.clone());
        }
        Ok(self.checkout(Checkout { tree, ..from }))
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        Ok(pack_tree(&self.tree(checkout)?))
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        let from = self.tree(checkout)?;
        let mut to = unpack_tree(workspace).map_err(|e| failed(format!("the workspace: {e}")))?;
        to.retain(|path, _| !path.is_repository_metadata());
        Ok(pack_diff(&changes(&from, &to)))
    }

    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        let from = unpack_tree(from).map_err(|e| failed(format!("the first workspace: {e}")))?;
        let to = unpack_tree(to).map_err(|e| failed(format!("the second workspace: {e}")))?;
        Ok(tree_changes(&from, &to))
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        let from = self.get(checkout)?;
        let tree = apply_diff(&from.tree, diff).map_err(|e| failed(format!("the diff: {e}")))?;
        Ok(self.checkout(Checkout { tree, ..from }))
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        let base = self.tree(base)?;
        let after = self.tree(after)?;
        Ok(tree_patch(&base, &after))
    }

    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        _commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        let from = self.get(checkout)?;
        let mut state = lock(&self.state);
        if state
            .branches
            .contains_key(&(from.repo.clone(), branch.clone()))
        {
            return Err(GitError::BranchExists);
        }
        let n = state.pushes.saturating_add(1);
        let width = from.base.as_str().len();
        let sha = CommitSha::parse(&format!("{n:0width$x}"))
            .map_err(|e| failed(format!("commit id {n}: {e}")))?;
        let key = (from.repo.clone(), sha.clone());
        if self.commits.contains_key(&key) || state.pushed.contains_key(&key) {
            return Err(failed(format!(
                "the next commit id {:?} is taken in {:?}",
                sha.as_str(),
                from.repo.as_str()
            )));
        }
        state.pushes = n;
        state.pushed.insert(
            key,
            Pushed {
                tree: from.tree,
                parents: vec![from.base],
            },
        );
        state
            .branches
            .insert((from.repo, branch.clone()), sha.clone());
        Ok(sha)
    }
}
