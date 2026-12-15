//! What opening a `Verify` pod may write into its workspace (ADR-079, D1
//! and D2).
//!
//! A pod's setup and data steps run code of the tree under verification,
//! where the workspace is writable, before the gate's first run. So after
//! every open the gate reads the workspace back, compares it with the one
//! it opened the pod from (`Git::changes_between`, which ignores nothing)
//! and ends with a [`JobFailure`] before any run when the open
//!
//! - **R1** changed or removed a path of that workspace, its generated
//!   `.git` included: the runs would see a tree that is not the one under
//!   verification;
//! - **R2** added a path at, above or beneath a runner path;
//! - **R3** added a path at a babel-plugin-macros name. A `package.json`
//!   beneath whose folder the checkout has no path passes: it configures
//!   the plugin only for generated files;
//! - **R4** (with `base_added`, so in the fix gate's pods after B) added a
//!   path pod B's open did not add, unless it lies beneath a generated
//!   folder: one B's open added a path beneath and the checkout has none;
//! - **R5** added a path that is not UTF-8, which R2, R3 and R6 cannot
//!   read;
//! - **R6** (ADR-077, D6) added a path at a name swc or svgr reads its
//!   configuration from or a TypeScript configuration name, which decide
//!   how the code beneath their folder is transformed or built, as the
//!   verifier refuses them in a diff. One passes when the checkout has no
//!   path beneath the folder a lookup finds it from (its own, or the one
//!   above a `.config` folder), unless that folder is the root or
//!   repository metadata: it configures generated files only.
//!
//! The opened workspace is the checkout's tree, without its gitlinks, and
//! a generated `.git`. So `Git::files` of the checkout answers whether the
//! opened workspace has a path beneath a folder, for every folder but
//! those in repository metadata, and no folder exemption applies there: a
//! path with a `.git` component passes R4 only if B's open added the same
//! path, and no `package.json` in one passes R3.

use boneli_app::{
    Git, JobFailure, RelativePath, Replica, ReplicaPodId, TreeFiles, TreePath, WorkspaceBytes,
    WorkspaceChanges,
};

use crate::runner_paths::{macro_component, macro_name, related, tool_config_name};
use crate::{failure, git_failure, replica_failure};

/// Judges what the open of pod `pod` did to the workspace it was opened
/// from, by the rules of this module. `base_added` is what pod B's open
/// added, ascending as `Git::changes_between` lists it, and `None` in a
/// pod of the base and in the reproduction gate's, where R4 does not
/// apply; `tree` lists the checkout the pod's workspace is the snapshot
/// of. The detail names the pod, the rule, how many paths broke it and,
/// for R2, the operator's runner path; it never holds a path the open
/// chose.
pub fn judge_open(
    pod: &str,
    changes: &WorkspaceChanges,
    base_added: Option<&[TreePath]>,
    tree: &TreeFiles,
    runner: &[RelativePath],
) -> Result<(), JobFailure> {
    let fail = |rule: &str, why: &str| {
        Err(failure(
            &format!("the open of pod {pod}"),
            &format!("{why}, so no test ran in it (ADR-079, {rule})"),
        ))
    };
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
    let added: Vec<&str> = changes
        .added
        .iter()
        .filter_map(|p| core::str::from_utf8(p.as_bytes()).ok())
        .collect();
    let unreadable = changes.added.len() - added.len();
    if unreadable > 0 {
        return fail(
            "R5",
            &format!(
                "the pod's setup or data steps added {unreadable} path(s) that are not UTF-8, \
                 which the name rules cannot read"
            ),
        );
    }
    for r in runner {
        let at = added.iter().filter(|p| related(p, r.as_str())).count();
        if at > 0 {
            return fail(
                "R2",
                &format!(
                    "the pod's setup or data steps added {at} path(s) at, above or beneath the \
                     runner path {:?}, which the test runner loads besides the tests",
                    r.as_str()
                ),
            );
        }
    }
    let named = added.iter().filter(|p| macro_refused(p, tree)).count();
    if named > 0 {
        return fail(
            "R3",
            &format!(
                "the pod's setup or data steps added {named} path(s) at a name \
                 babel-plugin-macros loads in the test runner's process"
            ),
        );
    }
    let configured = added
        .iter()
        .filter(|p| tool_config_refused(p, tree))
        .count();
    if configured > 0 {
        return fail(
            "R6",
            &format!(
                "the pod's setup or data steps added {configured} path(s) at a name swc, svgr \
                 or TypeScript reads its configuration from, beside files of the checkout \
                 (ADR-077, D6)"
            ),
        );
    }
    let Some(base_added) = base_added else {
        return Ok(());
    };
    let new = changes
        .added
        .iter()
        .filter(|p| {
            base_added.binary_search(p).is_err() && !in_generated_folder(p, base_added, tree)
        })
        .count();
    if new > 0 {
        return fail(
            "R4",
            &format!(
                "the pod's setup or data steps added {new} path(s) the base's own open does not \
                 make, outside every folder it generates"
            ),
        );
    }
    Ok(())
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
/// root, beneath which B's open added a path and the checkout has none.
/// Never for repository metadata, whose generated part `tree` does not
/// list.
fn in_generated_folder(path: &TreePath, base_added: &[TreePath], tree: &TreeFiles) -> bool {
    let bytes = path.as_bytes();
    !path.is_repository_metadata()
        && bytes
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'/')
            .any(|(at, _)| {
                let folder = &bytes[..at];
                any_beneath(base_added, folder, TreePath::as_bytes)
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
    pub(crate) base_added: Option<&'a [TreePath]>,
    /// The operator's runner paths.
    pub(crate) runner: &'a [RelativePath],
}

/// Reads the workspace of the open pod `pod` back, judges what its open
/// did to it ([`judge_open`]) and gives the paths the open added.
pub(crate) fn check<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    pod: &ReplicaPodId,
    opened: &Opened<'_>,
) -> Result<Vec<TreePath>, JobFailure> {
    let name = opened.name;
    let exported = replica
        .export(pod)
        .map_err(|e| replica_failure(&format!("export (pod {name})"), &e))?;
    let changes = git
        .changes_between(opened.workspace.as_bytes(), &exported)
        .map_err(|e| git_failure(&format!("changes_between (pod {name})"), &e))?;
    judge_open(
        name,
        &changes,
        opened.base_added,
        opened.tree,
        opened.runner,
    )?;
    Ok(changes.added)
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
        let base = base.map(paths);
        judge_open(
            "F",
            &added(new),
            base.as_deref(),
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
        for base in [None, Some(&paths(&["src/foo.ts"])[..])] {
            let detail = judge_open("B", &changes, base, &checkout(), &[])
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
        let detail = judge_open("B", &changes, None, &checkout(), &[])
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
        let detail = judge_open("B", &changes, None, &checkout(), &[])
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
        let base = paths(&["vendor/gen/a"]);
        let got = judge_open("F", &added(&["vendor/b"]), Some(&base), &only_link, &[]);
        assert!(got.is_err(), "vendor holds a gitlink");
    }

    /// The root is never a generated folder, not even of an empty
    /// checkout.
    #[test]
    fn the_root_is_never_generated() {
        let base = paths(&["a.ts"]);
        let got = judge_open(
            "F",
            &added(&["b.ts"]),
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
        for base in [None, Some(&changes.added[..])] {
            let detail = judge_open("F", &changes, base, &checkout(), &[])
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
}
