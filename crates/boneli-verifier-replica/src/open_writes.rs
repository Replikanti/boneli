//! What opening a `Verify` pod may write into its workspace (ADR-079, D1
//! and D2; ADR-089, D3; ADR-121, D2).
//!
//! A pod's setup and data steps run code of the tree under verification,
//! where the workspace is writable, before the gate's first run. So after
//! every open the gate reads the workspace back with the nodes its export
//! skips (`Replica::export_with_skipped`: empty folders, FIFOs, sockets
//! and devices, ADR-089), compares the workspace with the one it opened
//! the pod from (`Git::changes_between`, which ignores nothing) and ends
//! with a [`JobFailure`] before any run when the listing is out of order
//! (an adapter fault), or when the open
//!
//! - **R1** changed or removed a path of that workspace, its generated
//!   `.git` included: the runs would see a tree that is not the one under
//!   verification;
//! - **R2** added a path at, above or beneath a runner path;
//! - **R3** added a path at a babel-plugin-macros name. A `package.json`
//!   beneath whose folder the checkout has no path passes: it configures
//!   the plugin only for generated files;
//! - **R4** (with the base's [`OpenAdded`], so in the fix gate's pods
//!   after B) added a path pod B's open did not add, unless it lies
//!   beneath a generated folder: one B's open added an exported path
//!   beneath and the checkout has none. A listed node passes only as the
//!   same node of B's listing (path and kind) or beneath such a folder;
//!   B's listing never makes a folder generated (ADR-089, D3);
//! - **R5** added a path that is not UTF-8, which R2, R3 and R6 cannot
//!   read;
//! - **R6** (ADR-077, D6) added a path at a name swc or svgr reads its
//!   configuration from or a TypeScript configuration name, which decide
//!   how the code beneath their folder is transformed or built, as the
//!   verifier refuses them in a diff. One passes when the checkout has no
//!   path beneath the folder a lookup finds it from (its own, or the one
//!   above a `.config` folder), unless that folder is the root or
//!   repository metadata: it configures generated files only;
//! - **R7** (ADR-121, D2; after B, as R4) left other symlinks than pod B's
//!   open: every link the open added must be one B's added, at the same
//!   path with the same target bytes, and every one of B's must be there.
//!   Generated folders are no exemption: a link in one may lead a reader
//!   that starts anywhere to a runner path;
//! - **R8** (ADR-121, D2; after B) could not make a folder B's open made,
//!   because the checkout tracks an entry there: a file or a symlink stands
//!   where a lookup of pod B passed a folder. A gitlink is no entry of the
//!   workspace, so one whose folder this open made too passes.
//!
//! R7 and R8 keep every lookup of pod B that ended at a tracked file ending
//! at the same one, or failing, whatever links the image, the sealed layers
//! or the kernel put on its way (ADR-121, D3).
//!
//! The name rules R2, R3, R5 and R6 run over the export's additions and the
//! listed nodes together: a listed node is an addition, as the opened
//! workspace (files and symlinks only, ADR-010) holds none.
//!
//! The opened workspace is the checkout's tree, without its gitlinks, and
//! a generated `.git`. So `Git::files` of the checkout answers whether the
//! opened workspace has a path beneath a folder, for every folder but
//! those in repository metadata, and no folder exemption applies there: a
//! path or listed node with a `.git` component passes R4 only if B's open
//! added the same path or listed the same node, and no `package.json` in
//! one passes R3. The empty folders a git command leaves there (such as
//! `.git/refs/tags`) meet no name rule and pass R4 as B's own.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use boneli_app::{
    AddedLink, Git, JobFailure, RelativePath, Replica, ReplicaPodId, SkippedKind, SkippedNode,
    TreeFiles, TreePath, WorkspaceBytes, WorkspaceChanges,
};

use crate::runner_paths::{macro_component, macro_name, related, tool_config_name};
use crate::{failure, git_failure, replica_failure};

/// What a pod's open added to the workspace it was opened from: the
/// export's additions, ascending as `Git::changes_between` lists them, and
/// the nodes the export skipped, in the order of
/// [`SkippedNode::tree_cmp`] (ADR-089, D3). Pod B's is what R4, R7 and R8
/// judge the later pods' opens by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenAdded {
    /// The paths the export holds and the opened workspace did not.
    pub exported: Vec<TreePath>,
    /// The nodes the export skipped, all of them additions.
    pub skipped: Vec<SkippedNode>,
    /// The symlinks among `exported`, with their targets (ADR-121).
    pub links: Vec<AddedLink>,
}

/// One addition of an open: a path of the export or a listed node.
#[derive(Clone, Copy)]
enum Added<'a> {
    Exported(&'a TreePath),
    Listed(&'a SkippedNode),
}

impl Added<'_> {
    fn path(&self) -> &TreePath {
        match self {
            Added::Exported(p) => p,
            Added::Listed(n) => &n.path,
        }
    }
}

/// How many of `broke` are listed nodes, by kind, for a detail: empty when
/// none is, else `", K of them node(s) the export skips (...)"`.
fn listed_note(broke: &[Added<'_>]) -> String {
    let mut counts = [0usize; 4];
    for added in broke {
        if let Added::Listed(node) = added {
            counts[match node.kind {
                SkippedKind::EmptyDirectory => 0,
                SkippedKind::Fifo => 1,
                SkippedKind::Socket => 2,
                SkippedKind::Device => 3,
            }] += 1;
        }
    }
    let listed: usize = counts.iter().sum();
    if listed == 0 {
        return String::new();
    }
    let kinds: Vec<String> = counts
        .iter()
        .zip(["empty folder(s)", "FIFO(s)", "socket(s)", "device(s)"])
        .filter(|(n, _)| **n > 0)
        .map(|(n, kind)| format!("{n} {kind}"))
        .collect();
    format!(
        ", {listed} of them node(s) the export skips ({})",
        kinds.join(", ")
    )
}

/// Judges what the open of pod `pod` did to the workspace it was opened
/// from, by the rules of this module. `changes` compares the export with
/// that workspace and `skipped` is the listing beside the export. `base`
/// is what pod B's open added, and `None` in a pod of the base and in the
/// reproduction gate's, where R4, R7 and R8 do not apply; `tree` lists the checkout
/// the pod's workspace is the snapshot of. The detail names the pod, the
/// rule, how many paths broke it, how many of them are listed nodes by
/// kind and, for R2, the operator's runner path; it never holds a path the
/// open chose.
pub fn judge_open(
    pod: &str,
    changes: &WorkspaceChanges,
    skipped: &[SkippedNode],
    base: Option<&OpenAdded>,
    tree: &TreeFiles,
    runner: &[RelativePath],
) -> Result<(), JobFailure> {
    let fail_of = |adr: &str, rule: &str, why: &str| {
        Err(failure(
            &format!("the open of pod {pod}"),
            &format!("{why}, so no test ran in it ({adr}, {rule})"),
        ))
    };
    let fail = |rule: &str, why: &str| fail_of("ADR-079", rule, why);
    // First: R4's lookup in B's listing relies on its order.
    if skipped
        .windows(2)
        .any(|w| w[0].tree_cmp(&w[1]) != Ordering::Less)
    {
        return Err(failure(
            &format!("the open of pod {pod}"),
            "the replica adapter listed the nodes the export skips out of tree order, an \
             adapter fault, so no test ran in it (ADR-089, D1)",
        ));
    }
    if !changes.changed.is_empty() || !changes.removed.is_empty() {
        return fail(
            "R1",
            &format!(
                "the pod's setup or data steps changed {} path(s) and removed {} of the \
                 workspace it was opened from, and its runs would see another tree than the one \
                 under verification",
                changes.changed.len(),
                changes.removed.len()
            ),
        );
    }
    // The name rules see the export's additions and the listing together.
    let all: Vec<Added<'_>> = changes
        .added
        .iter()
        .map(Added::Exported)
        .chain(skipped.iter().map(Added::Listed))
        .collect();
    let unreadable: Vec<Added<'_>> = all
        .iter()
        .copied()
        .filter(|a| core::str::from_utf8(a.path().as_bytes()).is_err())
        .collect();
    if !unreadable.is_empty() {
        return fail(
            "R5",
            &format!(
                "the pod's setup or data steps added {} path(s){} that are not UTF-8, which the \
                 name rules cannot read",
                unreadable.len(),
                listed_note(&unreadable)
            ),
        );
    }
    let named: Vec<(&str, Added<'_>)> = all
        .iter()
        .filter_map(|a| Some((core::str::from_utf8(a.path().as_bytes()).ok()?, *a)))
        .collect();
    for r in runner {
        let at: Vec<Added<'_>> = named
            .iter()
            .filter(|(p, _)| related(p, r.as_str()))
            .map(|(_, a)| *a)
            .collect();
        if !at.is_empty() {
            return fail(
                "R2",
                &format!(
                    "the pod's setup or data steps added {} path(s){} at, above or beneath the \
                     runner path {:?}, which the test runner loads besides the tests",
                    at.len(),
                    listed_note(&at),
                    r.as_str()
                ),
            );
        }
    }
    let macros: Vec<Added<'_>> = named
        .iter()
        .filter(|(p, _)| macro_refused(p, tree))
        .map(|(_, a)| *a)
        .collect();
    if !macros.is_empty() {
        return fail(
            "R3",
            &format!(
                "the pod's setup or data steps added {} path(s){} at a name babel-plugin-macros \
                 loads in the test runner's process",
                macros.len(),
                listed_note(&macros)
            ),
        );
    }
    let configured: Vec<Added<'_>> = named
        .iter()
        .filter(|(p, _)| tool_config_refused(p, tree))
        .map(|(_, a)| *a)
        .collect();
    if !configured.is_empty() {
        return fail(
            "R6",
            &format!(
                "the pod's setup or data steps added {} path(s){} at a name swc, svgr or \
                 TypeScript reads its configuration from, beside files of the checkout \
                 (ADR-077, D6)",
                configured.len(),
                listed_note(&configured)
            ),
        );
    }
    let Some(base) = base else {
        return Ok(());
    };
    let new: Vec<Added<'_>> = all
        .iter()
        .copied()
        .filter(|a| {
            let made_by_b = match a {
                Added::Exported(p) => base.exported.binary_search(p).is_ok(),
                Added::Listed(node) => base
                    .skipped
                    .binary_search_by(|b| b.tree_cmp(node))
                    .is_ok_and(|at| base.skipped[at].kind == node.kind),
            };
            // Only B's exported additions make a folder generated.
            !made_by_b && !in_generated_folder(a.path(), &base.exported, tree)
        })
        .collect();
    if !new.is_empty() {
        return fail(
            "R4",
            &format!(
                "the pod's setup or data steps added {} path(s){} the base's own open does not \
                 make, outside every folder it generates",
                new.len(),
                listed_note(&new)
            ),
        );
    }
    let links = LinkChanges::between(&base.links, &changes.added_links);
    if links != LinkChanges::default() {
        return fail_of(
            "ADR-121",
            "R7",
            &format!(
                "the pod's setup or data steps left other symlinks than the base's own open: \
                 {} new, {} missing and {} with another target; one of them may lead the test \
                 runner to other code than on the base",
                links.new, links.missing, links.retargeted
            ),
        );
    }
    let blocked = blocked_folders(
        tree,
        &folders_made(&base.exported, &base.skipped),
        &folders_made(&changes.added, skipped),
    );
    if blocked > 0 {
        return fail_of(
            "ADR-121",
            "R8",
            &format!(
                "the checkout has {blocked} path(s) where the base's own open makes a folder \
                 this open did not make, and what a link leads to through such a folder may be \
                 other code than on the base"
            ),
        );
    }
    Ok(())
}

/// How the symlinks a pod's open added differ from pod B's (R7), counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LinkChanges {
    /// Links at paths where B's open added none.
    new: usize,
    /// Paths of B's links where this open added none: nothing is there, a
    /// file is, or the checkout tracks the path.
    missing: usize,
    /// Links at the path of one of B's, with another target.
    retargeted: usize,
}

impl LinkChanges {
    pub(crate) fn between(base: &[AddedLink], now: &[AddedLink]) -> LinkChanges {
        let was: BTreeMap<&TreePath, &[u8]> = by_path(base);
        let is: BTreeMap<&TreePath, &[u8]> = by_path(now);
        let mut changes = LinkChanges {
            missing: was.keys().filter(|p| !is.contains_key(*p)).count(),
            ..LinkChanges::default()
        };
        for (path, target) in &is {
            match was.get(path) {
                None => changes.new += 1,
                Some(old) if old != target => changes.retargeted += 1,
                Some(_) => {}
            }
        }
        changes
    }
}

/// The targets of `links` by path.
fn by_path(links: &[AddedLink]) -> BTreeMap<&TreePath, &[u8]> {
    links
        .iter()
        .map(|l| (&l.path, l.target.as_slice()))
        .collect()
}

/// Every folder an open made or added to: each one above a path it added or
/// a node it listed, and each empty folder it left.
pub(crate) fn folders_made<'a>(
    exported: &'a [TreePath],
    skipped: &'a [SkippedNode],
) -> BTreeSet<&'a [u8]> {
    let above = |path: &'a TreePath| {
        let bytes = path.as_bytes();
        bytes
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'/')
            .map(move |(at, _)| &bytes[..at])
    };
    exported
        .iter()
        .chain(skipped.iter().map(|n| &n.path))
        .flat_map(above)
        .chain(
            skipped
                .iter()
                .filter(|n| n.kind == SkippedKind::EmptyDirectory)
                .map(|n| n.path.as_bytes()),
        )
        .collect()
}

/// How many entries of the checkout are at a folder of `was`, which B's
/// open made, that is none of `now`, this open's (R8). A file or a symlink
/// at such a path keeps the open from making the folder; the workspace
/// lacks a gitlink, so an open can make its folder.
pub(crate) fn blocked_folders(
    tree: &TreeFiles,
    was: &BTreeSet<&[u8]>,
    now: &BTreeSet<&[u8]>,
) -> usize {
    tree.files
        .iter()
        .map(|p| p.as_str().as_bytes())
        .chain(tree.others.iter().map(TreePath::as_bytes))
        .filter(|p| was.contains(p) && !now.contains(p))
        .count()
}

/// Whether one of `paths`, ascending in byte order, lies beneath `folder`.
fn any_beneath<P>(paths: &[P], folder: &[u8], bytes: impl Fn(&P) -> &[u8]) -> bool {
    let mut prefix = folder.to_vec();
    prefix.push(b'/');
    // The first path not before `folder/` is beneath it if any is.
    let at = paths.partition_point(|p| bytes(p) < prefix.as_slice());
    paths.get(at).is_some_and(|p| bytes(p).starts_with(&prefix))
}

/// Whether the checkout has a path beneath `folder`, which is no
/// repository metadata: then the opened workspace has one exactly when the
/// checkout has (a gitlink, which the workspace leaves out, counts too).
fn tracked_beneath(tree: &TreeFiles, folder: &[u8]) -> bool {
    any_beneath(&tree.files, folder, |p| p.as_str().as_bytes())
        || any_beneath(&tree.others, folder, TreePath::as_bytes)
}

/// Whether the added `path` is at a name babel-plugin-macros loads (R3). A
/// `package.json` passes when the checkout has no path beneath its folder,
/// unless the folder is the root, repository metadata or a macro module.
fn macro_refused(path: &str, tree: &TreeFiles) -> bool {
    if macro_name(path).is_none() {
        return false;
    }
    let Some((folder, "package.json")) = path.rsplit_once('/') else {
        return true;
    };
    folder.split('/').any(|c| c == ".git" || macro_component(c))
        || tracked_beneath(tree, folder.as_bytes())
}

/// Whether the added `path` is at a transform or build tool configuration
/// name (R6) in a folder the checkout has a path beneath: the folder a
/// lookup finds it from, the one above a `.config` folder for a name in
/// one. The root and repository metadata never pass.
fn tool_config_refused(path: &str, tree: &TreeFiles) -> bool {
    if tool_config_name(path).is_none() {
        return false;
    }
    let Some((folder, _)) = path.rsplit_once('/') else {
        return true;
    };
    if folder == ".config" {
        return true;
    }
    let folder = folder.strip_suffix("/.config").unwrap_or(folder);
    folder.split('/').any(|c| c == ".git") || tracked_beneath(tree, folder.as_bytes())
}

/// Whether `path` lies beneath a generated folder (R4): a folder, not the
/// root, beneath which B's open added an exported path and the checkout
/// has none. Never for repository metadata, whose generated part `tree`
/// does not list.
fn in_generated_folder(path: &TreePath, base_exported: &[TreePath], tree: &TreeFiles) -> bool {
    let bytes = path.as_bytes();
    !path.is_repository_metadata()
        && bytes
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'/')
            .any(|(at, _)| {
                let folder = &bytes[..at];
                any_beneath(base_exported, folder, TreePath::as_bytes)
                    && !tracked_beneath(tree, folder)
            })
}

/// What a gate opened a pod from and what it judges the open by.
pub(crate) struct Opened<'a> {
    /// The pod's name in a detail.
    pub(crate) name: &'a str,
    /// The workspace the pod was opened from.
    pub(crate) workspace: &'a WorkspaceBytes,
    /// The checkout that workspace is the snapshot of.
    pub(crate) tree: &'a TreeFiles,
    /// What pod B's open added, in the fix gate's pods after it.
    pub(crate) base: Option<&'a OpenAdded>,
    /// The operator's runner paths.
    pub(crate) runner: &'a [RelativePath],
}

/// Reads the workspace of the open pod `pod` back with the nodes its
/// export skips (`Replica::export_with_skipped`, ADR-089), judges what its
/// open did to it ([`judge_open`]) and gives what the open added.
pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    pod: &ReplicaPodId,
    opened: &Opened<'_>,
) -> Result<OpenAdded, JobFailure> {
    let name = opened.name;
    let exported = replica
        .export_with_skipped(pod)
        .map_err(|e| replica_failure(&format!("export_with_skipped (pod {name})"), &e))?;
    let changes = git
        .changes_between(opened.workspace.as_bytes(), &exported.workspace)
        .map_err(|e| git_failure(&format!("changes_between (pod {name})"), &e))?;
    judge_open(
        name,
        &changes,
        &exported.skipped,
        opened.base,
        opened.tree,
        opened.runner,
    )?;
    Ok(OpenAdded {
        exported: changes.added,
        skipped: exported.skipped,
        links: changes.added_links,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNER: [&str; 5] = [
        "vitest.config.ts",
        "vitest.config.mts",
        ".env.local",
        ".config",
        "a/b.ts",
    ];

    fn paths(paths: &[&str]) -> Vec<TreePath> {
        let mut paths: Vec<TreePath> = paths
            .iter()
            .map(|p| TreePath::parse(p.as_bytes()).expect("fixed path"))
            .collect();
        paths.sort();
        paths
    }

    fn runner(paths: &[&str]) -> Vec<RelativePath> {
        paths
            .iter()
            .map(|p| RelativePath::parse(p).expect("fixed path"))
            .collect()
    }

    /// A checkout of these files and other entries.
    fn tree(files: &[&str], others: &[&str]) -> TreeFiles {
        let mut files = runner(files);
        files.sort();
        TreeFiles {
            files,
            others: paths(others),
            links: Vec::new(),
        }
    }

    /// The checkout most tests use.
    fn checkout() -> TreeFiles {
        tree(
            &[
                "package.json",
                "packages/prisma/schema.prisma",
                "pkg/dist/keep.txt",
                "src/foo.ts",
                "vitest.config.mts",
            ],
            &["packages/prisma/.env"],
        )
    }

    fn added(added: &[&str]) -> WorkspaceChanges {
        WorkspaceChanges {
            added: paths(added),
            ..WorkspaceChanges::default()
        }
    }

    /// The verdict on an open that added `new`: after B's open added
    /// `base` (a fix gate's later pod), or with `None` in a pod of the
    /// base.
    fn judge(new: &[&str], base: Option<&[&str]>) -> Result<(), String> {
        judge_listed(new, &[], base.map(|b| (b, &[][..])))
    }

    /// What B's open added and listed, as test literals.
    type Base<'a> = (&'a [&'a str], &'a [(&'a str, SkippedKind)]);

    /// A listing of `(path, kind)` pairs, put in tree order.
    fn listing(nodes: &[(&str, SkippedKind)]) -> Vec<SkippedNode> {
        let mut nodes: Vec<SkippedNode> = nodes
            .iter()
            .map(|(p, kind)| SkippedNode {
                path: TreePath::parse(p.as_bytes()).expect("fixed path"),
                kind: *kind,
            })
            .collect();
        nodes.sort_by(SkippedNode::tree_cmp);
        nodes
    }

    /// What B's open added: these exported paths and listed nodes.
    fn base_of(exported: &[&str], listed: &[(&str, SkippedKind)]) -> OpenAdded {
        OpenAdded {
            exported: paths(exported),
            skipped: listing(listed),
            links: Vec::new(),
        }
    }

    /// The verdict on an open that added `new` to the export and listed
    /// `listed`: after B's open added and listed `base` (a fix gate's
    /// later pod), or with `None` in a pod of the base.
    fn judge_listed(
        new: &[&str],
        listed: &[(&str, SkippedKind)],
        base: Option<Base<'_>>,
    ) -> Result<(), String> {
        let base = base.map(|(exported, listed)| base_of(exported, listed));
        judge_open(
            "F",
            &added(new),
            &listing(listed),
            base.as_ref(),
            &checkout(),
            &runner(&RUNNER),
        )
        .map_err(|f| String::from(f.detail()))
    }

    /// Refused in a pod after B under `rule`, with a detail that names the
    /// pod and repeats no added path.
    fn refused(new: &[&str], base: &[&str], rule: &str) {
        let detail = judge(new, Some(base)).expect_err("refused");
        assert!(detail.starts_with("the open of pod F: "), "{detail}");
        assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
        for path in new {
            assert!(
                RUNNER.contains(path) || !path.contains(['.', '/']) || !detail.contains(path),
                "{path} in {detail}"
            );
        }
    }

    #[test]
    fn untouched_open_passes() {
        assert_eq!(judge(&[], None), Ok(()));
        assert_eq!(judge(&[], Some(&[])), Ok(()));
        // B's open added paths the later open did not: a subset passes.
        assert_eq!(judge(&[], Some(&["gen/a.ts"])), Ok(()));
    }

    #[test]
    fn changed_path_is_refused() {
        let changes = WorkspaceChanges {
            changed: paths(&["src/foo.ts"]),
            ..WorkspaceChanges::default()
        };
        // In every pod, the base's own included.
        let b = base_of(&["src/foo.ts"], &[]);
        for base in [None, Some(&b)] {
            let detail = judge_open("B", &changes, &[], base, &checkout(), &[])
                .expect_err("changed")
                .detail()
                .to_owned();
            assert!(detail.contains("(ADR-079, R1)"), "{detail}");
            assert!(
                detail.contains("changed 1 path(s) and removed 0"),
                "{detail}"
            );
            assert!(!detail.contains("src/foo.ts"), "{detail}");
        }
    }

    #[test]
    fn removed_path_is_refused() {
        let changes = WorkspaceChanges {
            removed: paths(&["package.json", "src/foo.ts"]),
            ..WorkspaceChanges::default()
        };
        let detail = judge_open("B", &changes, &[], None, &checkout(), &[])
            .expect_err("removed")
            .detail()
            .to_owned();
        assert!(detail.contains("(ADR-079, R1)"), "{detail}");
        assert!(
            detail.contains("changed 0 path(s) and removed 2"),
            "{detail}"
        );
    }

    /// A git command in an open rewrites the generated index: R1.
    #[test]
    fn changed_repository_metadata_is_refused() {
        let changes = WorkspaceChanges {
            changed: paths(&[".git/index"]),
            ..WorkspaceChanges::default()
        };
        let detail = judge_open("B", &changes, &[], None, &checkout(), &[])
            .expect_err("changed")
            .detail()
            .to_owned();
        assert!(detail.contains("(ADR-079, R1)"), "{detail}");
    }

    #[test]
    fn absent_runner_path_is_refused() {
        refused(&["vitest.config.ts"], &[], "R2");
        // In a pod of the base too, and where B's open made the same one.
        let detail = judge(&["vitest.config.ts"], None).expect_err("the base");
        assert!(detail.contains("(ADR-079, R2)"), "{detail}");
        assert!(detail.contains("\"vitest.config.ts\""), "{detail}");
        refused(&["vitest.config.ts"], &["vitest.config.ts"], "R2");
    }

    #[test]
    fn added_beneath_a_runner_folder_is_refused() {
        refused(&[".config/x"], &[".config/x"], "R2");
    }

    #[test]
    fn added_file_above_an_absent_runner_path_is_refused() {
        refused(&["a"], &["a"], "R2");
    }

    /// `.env.local.bak` is beside the runner path `.env.local`, not
    /// beneath it: R2 passes it, and R4 refuses it at the root.
    #[test]
    fn runner_prefix_sibling_is_not_a_runner_path() {
        assert_eq!(judge(&[".env.local.bak"], None), Ok(()));
        assert_eq!(
            judge(&[".env.local.bak"], Some(&[".env.local.bak"])),
            Ok(())
        );
        refused(&[".env.local.bak"], &[], "R4");
    }

    #[test]
    fn base_added_nothing_and_fix_adds_one_is_refused() {
        refused(&["gen/a.ts"], &[], "R4");
        assert_eq!(judge(&["gen/a.ts"], None), Ok(()), "a pod of the base");
    }

    #[test]
    fn addition_the_base_made_passes() {
        // Beneath a tracked folder too: the same path.
        assert_eq!(judge(&["src/gen.ts"], Some(&["src/gen.ts"])), Ok(()));
        // The first and the last of B's additions.
        let base = &["aa.ts", "mm.ts", "zz.ts"][..];
        assert_eq!(judge(base, Some(base)), Ok(()));
    }

    #[test]
    fn addition_beneath_a_base_generated_folder_passes() {
        assert_eq!(
            judge(
                &["packages/prisma/zod/New.ts"],
                Some(&["packages/prisma/zod/index.ts"])
            ),
            Ok(())
        );
        // At a depth B's open did not reach.
        assert_eq!(judge(&["gen/x/y/z.ts"], Some(&["gen/a.ts"])), Ok(()));
    }

    #[test]
    fn generated_folder_match_is_by_component() {
        refused(&["gen2/a.ts"], &["gen/a.ts"], "R4");
        refused(&["ge/a.ts"], &["gen/a.ts"], "R4");
        // `gen.ts` sorts between `gen` and `gen/`: no path beneath `gen`.
        refused(&["gen/a.ts"], &["gen.ts"], "R4");
    }

    #[test]
    fn generated_folder_that_holds_a_tracked_path_is_not_generated() {
        refused(&["pkg/dist/new.js"], &["pkg/dist/index.js"], "R4");
        // Nor does one entry that is no file make it generated: a symlink
        // or a gitlink beneath it is tracked too.
        refused(&["packages/prisma/x"], &["packages/prisma/y"], "R4");
        let only_link = tree(&["package.json"], &["vendor/lib"]);
        let base = base_of(&["vendor/gen/a"], &[]);
        let got = judge_open(
            "F",
            &added(&["vendor/b"]),
            &[],
            Some(&base),
            &only_link,
            &[],
        );
        assert!(got.is_err(), "vendor holds a gitlink");
    }

    /// The root is never a generated folder, not even of an empty
    /// checkout.
    #[test]
    fn the_root_is_never_generated() {
        let base = base_of(&["a.ts"], &[]);
        let got = judge_open(
            "F",
            &added(&["b.ts"]),
            &[],
            Some(&base),
            &TreeFiles::default(),
            &[],
        );
        assert!(got.is_err());
    }

    #[test]
    fn symlink_over_a_generated_folder_is_refused() {
        // The folder is gone, so the path itself is the addition.
        refused(&["gen"], &["gen/a.ts", "gen/b.ts"], "R4");
    }

    #[test]
    fn new_addition_in_a_tracked_folder_is_refused() {
        // A shadow module beside a tracked one, also where B's open added
        // another path there.
        refused(&["src/foo.js"], &[], "R4");
        refused(&["src/foo.js"], &["src/gen.ts"], "R4");
    }

    #[test]
    fn cache_folder_the_base_did_not_make_is_refused() {
        refused(&[".jest-cache/haste-map"], &["gen/a.ts"], "R4");
    }

    /// Repository metadata gets no folder exemption: `.git/hooks`, which
    /// the generated `.git` lacks, is no generated folder however B's open
    /// filled it, and only the same path passes.
    #[test]
    fn repository_metadata_passes_only_at_the_same_path() {
        let base = &[".git/hooks/pre-commit", "gen/.git/config", "gen/a.ts"][..];
        assert_eq!(judge(base, None), Ok(()), "a pod of the base");
        assert_eq!(judge(base, Some(base)), Ok(()), "the same paths");
        for new in [
            ".git/hooks/post-checkout",
            ".git/commondir",
            ".git/hooks/pre-commit/x",
            "gen/.git/hooks/x",
            "gen/x/.git",
        ] {
            refused(&[new], base, "R4");
        }
        // Exactly the name: a look-alike beneath a generated folder is
        // judged like any other path.
        assert_eq!(judge(&["gen/.gitx/a"], Some(base)), Ok(()));
        assert_eq!(judge(&["gen/b.ts"], Some(base)), Ok(()));
    }

    #[test]
    fn package_json_in_repository_metadata_is_refused() {
        for new in [".git/hooks/package.json", "gen/.git/package.json"] {
            refused(&[new], &[new], "R3");
            assert!(judge(&[new], None).is_err(), "{new} in a pod of the base");
        }
    }

    #[test]
    fn added_package_json_in_a_tracked_folder_is_refused() {
        refused(&["src/package.json"], &["src/package.json"], "R3");
        // Above a tracked folder, and at the root of any checkout.
        refused(&["packages/package.json"], &["packages/package.json"], "R3");
        let got = judge_open(
            "B",
            &added(&["package.json"]),
            &[],
            None,
            &TreeFiles::default(),
            &[],
        );
        assert!(got.is_err(), "the root");
    }

    #[test]
    fn added_package_json_in_a_generated_folder_passes() {
        let client = "tmp/.prisma/client/package.json";
        assert_eq!(judge(&[client], None), Ok(()));
        assert_eq!(judge(&[client], Some(&[client])), Ok(()));
        // R3 only: after B, R4 still wants the path or its folder of B.
        refused(&[client], &[], "R4");
    }

    #[test]
    fn added_macro_module_is_refused() {
        for new in ["gen/x.macro.js", "gen/macro/index.js"] {
            refused(&[new], &[new], "R3");
        }
        // The exemption is for the configuration name, not for a folder
        // that is a macro module.
        refused(
            &["gen/x.macro/package.json"],
            &["gen/x.macro/package.json"],
            "R3",
        );
    }

    #[test]
    fn added_macro_config_is_refused() {
        for new in [
            "gen/.babel-plugin-macrosrc",
            "babel-plugin-macros.config.js",
        ] {
            refused(&[new], &[new], "R3");
        }
    }

    /// R6 (ADR-077, D6): a transform or build tool configuration name the
    /// open adds beside files of the checkout is refused in every pod; in
    /// a generated folder it passes R6, and R4 still judges it after B.
    #[test]
    fn added_tool_config_beside_the_checkout_is_refused() {
        for new in [
            "tsconfig.json",
            "src/tsconfig.json",
            "src/jsconfig.json",
            "src/tsconfig.lib.json",
            "packages/prisma/tsconfig.app.spec.json",
            ".swcrc",
            "src/.swcrc",
            "src/.svgrrc.json",
            "src/svgr.config.mjs",
            "src/.config",
            "packages/.config/svgrrc.yaml",
            "src/.config/svgrrc",
            "gen/.git/tsconfig.json",
        ] {
            refused(&[new], &[new], "R6");
            assert!(judge(&[new], None).is_err(), "{new} in a pod of the base");
        }
    }

    #[test]
    fn added_tool_config_in_a_generated_folder_passes() {
        for new in [
            "gen/tsconfig.json",
            "pkg/dist/out/tsconfig.lib.json",
            "gen/.swcrc",
            "gen/.config/svgrrc.json",
        ] {
            assert_eq!(judge(&[new], None), Ok(()), "{new}");
            assert_eq!(judge(&[new], Some(&[new])), Ok(()), "{new}");
            refused(&[new], &[], "R4");
        }
        // Near misses are no configuration name at all.
        for new in ["src/tsconfig.tsbuildinfo", "src/my-tsconfig.json"] {
            assert_eq!(judge(&[new], None), Ok(()), "{new}");
        }
    }

    #[test]
    fn non_utf8_addition_is_refused() {
        let bytes = |b: &[u8]| TreePath::parse(b).expect("fixed path");
        let changes = WorkspaceChanges {
            added: vec![bytes(b"gen/\xff.ts")],
            ..WorkspaceChanges::default()
        };
        let b = OpenAdded {
            exported: changes.added.clone(),
            ..OpenAdded::default()
        };
        for base in [None, Some(&b)] {
            let detail = judge_open("F", &changes, &[], base, &checkout(), &[])
                .expect_err("not UTF-8")
                .detail()
                .to_owned();
            assert!(detail.contains("(ADR-079, R5)"), "{detail}");
        }
    }

    /// Bytes decide: a name that looks like a runner path is another
    /// file, which a pod of the base may make and a later pod may not.
    #[test]
    fn lookalikes_pass_the_name_rule_and_fail_r4() {
        for new in [
            "vitest.config.\u{200B}mts",
            "vit\u{0435}st.config.mts",
            "vitest.config.mts ",
            "Vitest.config.mts",
        ] {
            assert_eq!(judge(&[new], None), Ok(()), "{new:?}");
            refused(&[new], &[], "R4");
        }
    }

    /// Every broken path is counted, wherever it lies in the list, and one
    /// good path beside it changes nothing.
    #[test]
    fn every_broken_path_counts() {
        let detail = judge(
            &["aa.js", "gen/b.ts", "src/foo.js", "zz.js"],
            Some(&["gen/a.ts"]),
        )
        .expect_err("three");
        assert!(detail.contains("added 3 path(s)"), "{detail}");
        refused(&["gen/b.ts", "zz.js"], &["gen/a.ts"], "R4");
        refused(&["aa.js", "gen/b.ts"], &["gen/a.ts"], "R4");
    }

    use SkippedKind::{Device, EmptyDirectory, Fifo, Socket};

    const KINDS: [SkippedKind; 4] = [EmptyDirectory, Fifo, Socket, Device];

    /// How a detail counts one listed node of `kind`.
    fn one_listed(kind: SkippedKind) -> String {
        let word = match kind {
            EmptyDirectory => "empty folder(s)",
            Fifo => "FIFO(s)",
            Socket => "socket(s)",
            Device => "device(s)",
        };
        format!("added 1 path(s), 1 of them node(s) the export skips (1 {word})")
    }

    /// Refused in a pod after B, whose open added and listed `base`, under
    /// `rule` when the open lists `path` as `kind`, with a detail that
    /// counts it by its kind and repeats no path the open chose.
    fn refused_listed(path: &str, kind: SkippedKind, base: Base<'_>, rule: &str) {
        let detail = judge_listed(&[], &[(path, kind)], Some(base)).expect_err("refused");
        assert!(detail.starts_with("the open of pod F: "), "{detail}");
        assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
        assert!(detail.contains(&one_listed(kind)), "{detail}");
        assert!(
            RUNNER.contains(&path) || !path.contains(['.', '/']) || !detail.contains(path),
            "{path} in {detail}"
        );
    }

    /// A listed node of every kind at, above or beneath a runner path is
    /// R2 in a pod of the base and after B, also where B listed the same
    /// node, and the detail names the runner path.
    #[test]
    fn skipped_at_a_runner_path_is_refused() {
        for kind in KINDS {
            for (path, runner) in [
                ("vitest.config.ts", "vitest.config.ts"),
                (".env.local", ".env.local"),
                ("a", "a/b.ts"),
                (".config/x", ".config"),
            ] {
                let detail = judge_listed(&[], &[(path, kind)], None).expect_err("the base");
                assert!(detail.contains("(ADR-079, R2)"), "{detail}");
                assert!(detail.contains(&format!("{runner:?}")), "{detail}");
                assert!(detail.contains(&one_listed(kind)), "{detail}");
                refused_listed(path, kind, (&[], &[(path, kind)]), "R2");
            }
        }
    }

    /// Every path the name rules refuse as an addition of the export is
    /// refused by the same rule as a listed node of every kind, and the
    /// look-alikes that pass the name rules pass them listed too and fail
    /// R4 after B alike.
    #[test]
    fn every_name_rule_refuses_a_skipped_node_too() {
        // Refused although B's open made the same path or node.
        for (path, rule) in [
            ("vitest.config.ts", "R2"),
            (".config/x", "R2"),
            ("a", "R2"),
            ("src/package.json", "R3"),
            ("packages/package.json", "R3"),
            (".git/hooks/package.json", "R3"),
            ("gen/.git/package.json", "R3"),
            ("gen/x.macro.js", "R3"),
            ("gen/macro/index.js", "R3"),
            ("gen/x.macro/package.json", "R3"),
            ("gen/.babel-plugin-macrosrc", "R3"),
            ("babel-plugin-macros.config.js", "R3"),
            ("src/tsconfig.json", "R6"),
            ("tsconfig.json", "R6"),
            ("src/.swcrc", "R6"),
            ("src/.config", "R6"),
            ("src/.config/svgrrc", "R6"),
            ("gen/.git/tsconfig.json", "R6"),
        ] {
            refused(&[path], &[path], rule);
            assert!(judge(&[path], None).is_err(), "{path} in a pod of the base");
            for kind in KINDS {
                refused_listed(path, kind, (&[], &[(path, kind)]), rule);
                let detail = judge_listed(&[], &[(path, kind)], None).expect_err("the base");
                assert!(detail.contains(&format!("(ADR-079, {rule})")), "{detail}");
            }
        }
        // Refused only after B, by R4.
        for (path, base) in [
            ("gen/a.ts", &[][..]),
            (".env.local.bak", &[]),
            ("src/foo.js", &["src/gen.ts"]),
            (".jest-cache/haste-map", &["gen/a.ts"]),
            ("gen2/a.ts", &["gen/a.ts"]),
            ("pkg/dist/new.js", &["pkg/dist/index.js"]),
            ("tmp/.prisma/client/package.json", &[]),
            ("vitest.config.\u{200B}mts", &[]),
            ("vit\u{0435}st.config.mts", &[]),
            ("vitest.config.mts ", &[]),
            ("Vitest.config.mts", &[]),
            ("gen/tsconfig.json", &[]),
            ("gen/.config/svgrrc.json", &[]),
            ("src/tsconfig.tsbuildinfo", &[]),
        ] {
            assert_eq!(judge(&[path], None), Ok(()), "{path:?}");
            refused(&[path], base, "R4");
            for kind in KINDS {
                assert_eq!(judge_listed(&[], &[(path, kind)], None), Ok(()), "{path:?}");
                refused_listed(path, kind, (base, &[]), "R4");
            }
        }
        // Not UTF-8: R5, in every pod.
        for kind in KINDS {
            let node = SkippedNode {
                path: TreePath::parse(b"gen/\xff.ts").expect("fixed path"),
                kind,
            };
            let b = OpenAdded {
                skipped: vec![node.clone()],
                ..OpenAdded::default()
            };
            for base in [None, Some(&b)] {
                let detail = judge_open(
                    "F",
                    &WorkspaceChanges::default(),
                    core::slice::from_ref(&node),
                    base,
                    &checkout(),
                    &[],
                )
                .expect_err("not UTF-8")
                .detail()
                .to_owned();
                assert!(detail.contains("(ADR-079, R5)"), "{detail}");
                assert!(detail.contains(&one_listed(kind)), "{detail}");
            }
        }
    }

    /// After B, a listed node passes when B listed the same node: the
    /// first, the last and every other of B's listing, alone and together;
    /// one before the first, past the last or between them is R4.
    #[test]
    fn listed_node_b_listed_passes() {
        let b = [
            ("aa", Fifo),
            ("gen0/a", Socket),
            ("src/m", EmptyDirectory),
            ("zz", Device),
        ];
        let base = (&[][..], &b[..]);
        for node in b {
            assert_eq!(judge_listed(&[], &[node], Some(base)), Ok(()), "{node:?}");
        }
        assert_eq!(judge_listed(&[], &b, Some(base)), Ok(()));
        for (path, kind) in [
            ("a0", Fifo),
            ("zzz", Device),
            ("m", EmptyDirectory),
            ("src/n", EmptyDirectory),
            ("gen0/b", Socket),
        ] {
            refused_listed(path, kind, base, "R4");
        }
    }

    /// The same path of another kind is another node: R4 after B.
    #[test]
    fn listed_kind_change_is_refused() {
        // An empty folder of B's open made a FIFO; a FIFO made a socket,
        // which sort alike.
        refused_listed(
            "src/cache",
            Fifo,
            (&[], &[("src/cache", EmptyDirectory)]),
            "R4",
        );
        refused_listed("gen0/s", Socket, (&[], &[("gen0/s", Fifo)]), "R4");
        refused_listed("gen0/s", Fifo, (&[], &[("gen0/s", Device)]), "R4");
        // A file of B's export made an empty folder.
        refused_listed("src/x", EmptyDirectory, (&["src/x"], &[]), "R4");
        // An empty folder of B's listing made a file of the export.
        let detail = judge_listed(
            &["src/cache"],
            &[],
            Some((&[], &[("src/cache", EmptyDirectory)])),
        )
        .expect_err("a file");
        assert!(detail.contains("(ADR-079, R4)"), "{detail}");
    }

    /// B's listing makes no folder generated: a cache folder B's open
    /// leaves empty, filled by a later open, is R4 (ADR-089, D3).
    #[test]
    fn b_listing_makes_no_folder_generated() {
        let base = (
            &[][..],
            &[("gen/empty", EmptyDirectory), ("cache/p", Fifo)][..],
        );
        let detail = judge_listed(&["gen/a.ts"], &[], Some(base)).expect_err("a file");
        assert!(detail.contains("(ADR-079, R4)"), "{detail}");
        refused_listed("gen/b", Fifo, base, "R4");
        refused_listed("gen/empty/x", Fifo, base, "R4");
        refused_listed("cache/q", EmptyDirectory, base, "R4");
        let detail = judge_listed(&["cache/q.js"], &[], Some(base)).expect_err("a file");
        assert!(detail.contains("(ADR-079, R4)"), "{detail}");
    }

    /// A listed node beneath a folder B's export made generated passes
    /// after B, as a file there does (ADR-089, known limit 1).
    #[test]
    fn listed_beneath_a_generated_folder_passes() {
        let base = (&["packages/prisma/zod/index.ts", "gen/a.ts"][..], &[][..]);
        for kind in KINDS {
            for path in [
                "packages/prisma/zod/cache",
                "packages/prisma/zod/x/y",
                "gen/x/y/z",
            ] {
                assert_eq!(
                    judge_listed(&[], &[(path, kind)], Some(base)),
                    Ok(()),
                    "{path}"
                );
            }
            // Not beside it, nor in a tracked folder B's export reached.
            refused_listed("packages/prisma/x", kind, base, "R4");
            refused_listed("gen2/x", kind, (&["gen/a.ts"], &[]), "R4");
            refused_listed("pkg/dist/x", kind, (&["pkg/dist/index.js"], &[]), "R4");
        }
    }

    /// Repository metadata: the empty folders a git command leaves in the
    /// generated `.git` meet no name rule, and after B pass only as B's own
    /// nodes, never beneath a generated folder.
    #[test]
    fn listed_repository_metadata_passes_only_as_b_listed() {
        let listed = [
            (".git/objects/info", EmptyDirectory),
            (".git/refs/tags", EmptyDirectory),
            ("gen/.git/hooks", EmptyDirectory),
        ];
        let base = (&["gen/a.ts"][..], &listed[..]);
        assert_eq!(
            judge_listed(&[], &listed, None),
            Ok(()),
            "a pod of the base"
        );
        assert_eq!(
            judge_listed(&[], &listed, Some(base)),
            Ok(()),
            "the same nodes"
        );
        for (path, kind) in [
            (".git/refs/heads", EmptyDirectory),
            (".git/refs/tags", Fifo),
            (".git/hooks/x", Fifo),
            ("gen/.git/x", Fifo),
            ("gen/x/.git", EmptyDirectory),
        ] {
            refused_listed(path, kind, base, "R4");
        }
        // Exactly the name: a look-alike beneath a generated folder is
        // judged like any other node.
        assert_eq!(
            judge_listed(&[], &[("gen/.gitx/a", Fifo)], Some(base)),
            Ok(())
        );
    }

    /// A listing out of tree order is an adapter fault, refused before any
    /// rule, in every pod.
    #[test]
    fn listing_out_of_order_is_a_job_failure() {
        let node = |path: &str, kind| SkippedNode {
            path: TreePath::parse(path.as_bytes()).expect("fixed path"),
            kind,
        };
        let changed = WorkspaceChanges {
            changed: paths(&["src/foo.ts"]),
            ..WorkspaceChanges::default()
        };
        for listing in [
            // Byte order, not tree order.
            vec![node("e", EmptyDirectory), node("e.p", Fifo)],
            vec![node("b", Fifo), node("a", Fifo)],
            // Equal in tree order.
            vec![node("x", Fifo), node("x", Socket)],
            vec![node("x", Fifo), node("x", Fifo)],
        ] {
            let b = OpenAdded::default();
            for (changes, base) in [
                (WorkspaceChanges::default(), None),
                (WorkspaceChanges::default(), Some(&b)),
                (changed.clone(), None),
            ] {
                let detail = judge_open("F", &changes, &listing, base, &checkout(), &[])
                    .expect_err("out of order")
                    .detail()
                    .to_owned();
                assert!(detail.contains("adapter fault"), "{detail}");
                assert!(detail.contains("(ADR-089, D1)"), "{detail}");
            }
        }
        // Tree order passes.
        let sorted = vec![node("e.p", Fifo), node("e", EmptyDirectory)];
        let got = judge_open(
            "F",
            &WorkspaceChanges::default(),
            &sorted,
            None,
            &checkout(),
            &[],
        );
        assert_eq!(got.map_err(|f| f.detail().to_owned()), Ok(()));
    }

    /// With nothing listed in either pod the verdicts are those of the
    /// export alone; and a listing of B's never admits an exported
    /// addition, not even at its own paths.
    #[test]
    fn empty_listing_changes_nothing() {
        let cases: [(&[&str], &[&str], Option<&str>); 6] = [
            (&[], &[], None),
            (&["gen/a.ts"], &["gen/a.ts"], None),
            (&["gen/x/y.ts"], &["gen/a.ts"], None),
            (&["gen/a.ts"], &[], Some("R4")),
            (&["src/foo.js"], &["src/gen.ts"], Some("R4")),
            (&["vitest.config.ts"], &["vitest.config.ts"], Some("R2")),
        ];
        for (new, base, rule) in cases {
            let got = judge_listed(new, &[], Some((base, &[])));
            assert_eq!(got, judge(new, Some(base)), "{new:?}");
            match rule {
                None => assert_eq!(got, Ok(())),
                Some(rule) => assert!(
                    got.as_ref()
                        .is_err_and(|d| d.contains(&format!("(ADR-079, {rule})"))
                            && !d.contains("the export skips")),
                    "{got:?}"
                ),
            }
            for kind in KINDS {
                let b_listed: Vec<(&str, SkippedKind)> = new.iter().map(|p| (*p, kind)).collect();
                let with = judge_listed(new, &[], Some((base, &b_listed)));
                assert_eq!(with.is_ok(), got.is_ok(), "{new:?} {kind:?}");
            }
        }
    }

    /// A detail counts the listed nodes among the broken paths by kind.
    #[test]
    fn detail_counts_listed_nodes_by_kind() {
        let detail = judge_listed(
            &[".config/a"],
            &[
                (".config/b", EmptyDirectory),
                (".config/c", Fifo),
                (".config/d", Fifo),
                ("gen/s", Socket),
            ],
            None,
        )
        .expect_err("R2");
        assert!(
            detail.contains(
                "added 4 path(s), 3 of them node(s) the export skips (1 empty folder(s), 2 \
                 FIFO(s)) at, above or beneath the runner path \".config\""
            ),
            "{detail}"
        );
        let detail = judge_listed(
            &["gen/b.ts"],
            &[("gen/c", Device), ("zz", Socket)],
            Some((&["gen/a.ts"], &[])),
        )
        .expect_err("R4");
        assert!(
            detail.contains(
                "added 1 path(s), 1 of them node(s) the export skips (1 socket(s)) the base's"
            ),
            "{detail}"
        );
    }

    /// Links as `(path, target)` pairs, in path order.
    fn linked(links: &[(&str, &[u8])]) -> Vec<AddedLink> {
        let mut links: Vec<AddedLink> = links
            .iter()
            .map(|(p, target)| AddedLink {
                path: TreePath::parse(p.as_bytes()).expect("fixed path"),
                target: target.to_vec(),
            })
            .collect();
        links.sort_by(|a, b| a.path.cmp(&b.path));
        links
    }

    /// What one open added: files, links and listed nodes.
    type Opening<'a> = (
        &'a [&'a str],
        &'a [(&'a str, &'a [u8])],
        &'a [(&'a str, SkippedKind)],
    );

    /// The verdict on the open `now` in a pod of `tree`, after pod B's open
    /// `base`, or in a pod of the base.
    fn judge_links(
        now: Opening<'_>,
        base: Option<Opening<'_>>,
        tree: &TreeFiles,
    ) -> Result<(), String> {
        let opening = |(files, links, listed): Opening<'_>| {
            let all: Vec<&str> = files
                .iter()
                .copied()
                .chain(links.iter().map(|(p, _)| *p))
                .collect();
            OpenAdded {
                links: linked(links),
                ..base_of(&all, listed)
            }
        };
        let now = opening(now);
        let changes = WorkspaceChanges {
            added: now.exported,
            added_links: now.links,
            ..WorkspaceChanges::default()
        };
        let base = base.map(opening);
        judge_open(
            "F",
            &changes,
            &now.skipped,
            base.as_ref(),
            tree,
            &runner(&RUNNER),
        )
        .map_err(|f| String::from(f.detail()))
    }

    /// Refused by R7 with these counts, and no path or target of a link in
    /// the detail.
    fn refused_links(now: Opening<'_>, base: Opening<'_>, counts: [usize; 3]) {
        let detail = judge_links(now, Some(base), &checkout()).expect_err("R7");
        assert!(detail.starts_with("the open of pod F: "), "{detail}");
        assert!(detail.ends_with("(ADR-121, R7)"), "{detail}");
        let [new, missing, retargeted] = counts;
        assert!(
            detail.contains(&format!(
                "{new} new, {missing} missing and {retargeted} with another target"
            )),
            "{detail}"
        );
        for (path, target) in now.1.iter().chain(base.1) {
            assert!(!detail.contains(path), "{path} in {detail}");
            let target = String::from_utf8_lossy(target);
            assert!(!detail.contains(&*target), "{target} in {detail}");
        }
    }

    #[test]
    fn same_links_as_the_base_pass() {
        let links: &[(&str, &[u8])] = &[
            ("gen/link", b"../src/foo.ts"),
            ("root-link", b"/"),
            ("src/loop.lnk", b"loop.lnk"),
        ];
        let open = (&["gen/a.ts"][..], links, &[][..]);
        assert_eq!(judge_links(open, Some(open), &checkout()), Ok(()));
        let none = (&[][..], &[][..], &[][..]);
        assert_eq!(judge_links(none, Some(none), &checkout()), Ok(()));
        // Files B's open added and this one did not still pass, as before.
        let fewer = (&[][..], links, &[][..]);
        assert_eq!(judge_links(fewer, Some(open), &checkout()), Ok(()));
    }

    #[test]
    fn retargeted_link_is_refused() {
        refused_links(
            (&[], &[("gen-link", b"evil.dir")], &[]),
            (&[], &[("gen-link", b"shared.dir")], &[]),
            [0, 0, 1],
        );
        // The first, one between and the last of three.
        let base: &[(&str, &[u8])] = &[
            ("gen/a.lnk", b"x.one"),
            ("gen/b.lnk", b"x.one"),
            ("gen/c.lnk", b"x.one"),
        ];
        for at in 0..3 {
            let mut now = base.to_vec();
            now[at].1 = b"x.two";
            refused_links((&[], &now, &[]), (&[], base, &[]), [0, 0, 1]);
        }
    }

    /// Nothing at the path, or an entry the checkout tracks there: R1 and
    /// R4 say nothing of a path an open no longer adds.
    #[test]
    fn missing_link_is_refused() {
        let base: Opening<'_> = (&["gen/a.ts"], &[("gen-link", b"shared.dir")], &[]);
        refused_links((&["gen/a.ts"], &[], &[]), base, [0, 1, 0]);
        let tracks = tree(&["package.json"], &["gen-link"]);
        let detail =
            judge_links((&["gen/a.ts"], &[], &[]), Some(base), &tracks).expect_err("tracked");
        assert!(detail.ends_with("(ADR-121, R7)"), "{detail}");
    }

    #[test]
    fn new_link_is_refused() {
        // At a path of B's, where B's open made a file: R4 passes it.
        refused_links(
            (&[], &[("src/gen.ts", b"foo.other")], &[]),
            (&["src/gen.ts"], &[], &[]),
            [1, 0, 0],
        );
        // Beside one of B's.
        refused_links(
            (
                &["gen/a.ts"],
                &[("gen/k.lnk", b"x.one"), ("gen/l.lnk", b"x.one")],
                &[],
            ),
            (&["gen/a.ts"], &[("gen/l.lnk", b"x.one")], &[]),
            [1, 0, 0],
        );
    }

    #[test]
    fn file_in_place_of_a_link_is_refused() {
        refused_links(
            (&["gen-link"], &[], &[]),
            (&[], &[("gen-link", b"shared.dir")], &[]),
            [0, 1, 0],
        );
        // An empty folder in its place, in a generated folder.
        refused_links(
            (&["gen/a.ts"], &[], &[("gen/k.lnk", EmptyDirectory)]),
            (&["gen/a.ts"], &[("gen/k.lnk", b"x.one")], &[]),
            [0, 1, 0],
        );
    }

    /// R4 passes any path in a folder B's open generated; R7 does not.
    #[test]
    fn link_in_a_generated_folder_is_compared() {
        let base: Opening<'_> = (&["gen/a.ts"], &[], &[]);
        assert_eq!(judge(&["gen/x/y.lnk"], Some(base.0)), Ok(()), "R4");
        refused_links(
            (&["gen/a.ts"], &[("gen/x/y.lnk", b"../../evil.dir")], &[]),
            base,
            [1, 0, 0],
        );
    }

    /// Two targets are the same only as bytes: not after normalizing them,
    /// and not after reading them as UTF-8 with replacements.
    #[test]
    fn link_targets_compare_as_bytes() {
        for (was, now) in [
            (&b"shared.dir"[..], &b"./shared.dir"[..]),
            (b"shared.dir", b"shared.dir/"),
            (b"\xff.dir", b"\xfe.dir"),
            (b"\xff.dir", "\u{FFFD}.dir".as_bytes()),
            ("e\u{301}.dir".as_bytes(), "\u{e9}.dir".as_bytes()),
        ] {
            let (b, f) = ([("gen-link", was)], [("gen-link", now)]);
            let detail = judge_links((&[], &f, &[]), Some((&[], &b, &[])), &checkout())
                .expect_err("another target");
            assert!(detail.contains("0 new, 0 missing and 1 with"), "{detail}");
            assert_eq!(
                judge_links((&[], &b, &[]), Some((&[], &b, &[])), &checkout()),
                Ok(())
            );
        }
    }

    /// A pod of the base and the reproduction gate's one pod have no
    /// reference: neither R7 nor R8 says anything there.
    #[test]
    fn links_are_not_compared_without_a_base() {
        let open: Opening<'_> = (
            &["gen/a.ts"],
            &[("m-link", b"/")],
            &[("empty-dir", EmptyDirectory)],
        );
        let tracks = tree(&["package.json", "gen"], &["empty-dir"]);
        assert_eq!(judge_links(open, None, &tracks), Ok(()));
    }

    /// Refused by R8 with this count, and no path of the tree in the
    /// detail.
    fn refused_entries(tree: &TreeFiles, now: Opening<'_>, base: Opening<'_>, count: usize) {
        let detail = judge_links(now, Some(base), tree).expect_err("R8");
        assert!(detail.starts_with("the open of pod F: "), "{detail}");
        assert!(detail.ends_with("(ADR-121, R8)"), "{detail}");
        assert!(
            detail.contains(&format!("the checkout has {count} path(s) where")),
            "{detail}"
        );
        assert!(!detail.contains("stage"), "{detail}");
    }

    /// The fix tracks a link, a file or a file at an uncitable path where
    /// B's open made a folder, at any depth of it.
    #[test]
    fn entry_above_a_generated_path_is_refused() {
        let base: Opening<'_> = (&["stage/sub/deep/made.txt"], &[], &[]);
        for (files, others) in [
            (&["stage/entry.js"][..], &["stage/sub"][..]),
            (&["stage/entry.js", "stage/sub"], &[]),
            (&["stage/sub/deep"], &[]),
            (&[], &["stage"]),
        ] {
            refused_entries(&tree(files, others), (&[], &[], &[]), base, 1);
        }
        // Above a node B's export skips.
        refused_entries(
            &tree(&["stage/sub"], &[]),
            (&[], &[], &[]),
            (&[], &[], &[("stage/sub/pipe", Fifo)]),
            1,
        );
        // Two of B's folders.
        refused_entries(
            &tree(&["stage/a"], &["stage/b"]),
            (&[], &[], &[]),
            (&["stage/a/x", "stage/b/x", "stage/c/x"], &[], &[]),
            2,
        );
    }

    #[test]
    fn entry_at_an_empty_folder_is_refused() {
        for listed in [
            ("stage/sub", EmptyDirectory),
            ("stage/sub/x", EmptyDirectory),
        ] {
            refused_entries(
                &tree(&["stage/entry.js"], &["stage/sub"]),
                (&[], &[], &[]),
                (&[], &[], &[listed]),
                1,
            );
        }
        // At a FIFO B's open left there is no folder to pass through.
        assert_eq!(
            judge_links(
                (&[], &[], &[]),
                Some((&[], &[], &[("stage/sub", Fifo)])),
                &tree(&["stage/sub"], &[])
            ),
            Ok(())
        );
    }

    /// An entry beside what B's open made, one at the very path of a file
    /// it made, and one beneath a folder it made take no folder away; nor
    /// does a gitlink, which the workspace lacks, where this open makes the
    /// folder too.
    #[test]
    fn entry_beside_a_generated_path_passes() {
        let base: Opening<'_> = (
            &["stage/sub/made.txt"],
            &[],
            &[("stage/empty", EmptyDirectory)],
        );
        for files in [
            &["stage/sub.ts", "stage/sub-x", "stage/su"][..],
            &["stage/sub/made.txt"],
            &["stage/sub/other.txt", "stage/empty/x"],
        ] {
            assert_eq!(
                judge_links((&[], &[], &[]), Some(base), &tree(files, &[])),
                Ok(()),
                "{files:?}"
            );
        }
        let gitlinks = tree(&["package.json"], &["stage/empty", "stage/sub"]);
        assert_eq!(judge_links(base, Some(base), &gitlinks), Ok(()));
        refused_entries(&gitlinks, (&[], &[], &[]), base, 2);
        // Only one of the two made again.
        refused_entries(&gitlinks, (&["stage/sub/made.txt"], &[], &[]), base, 1);
    }
}
