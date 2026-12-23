//! What a diff under verification must not touch (ADR-065, D5): the code
//! that writes the report the gates judge (#13's requirement, ADR-058 D7).
//!
//! - **Runner paths** (`Replica::runner_paths`, ADR-065 D2): a change at a
//!   runner path, beneath one or above one (a file or link replacing a
//!   directory that holds one) is refused. Paths compare as written: the
//!   runner loads the exact path, so `Setup/vitest.ts` or a look-alike
//!   letter is another file.
//! - **Base links**: a symlink of the base at, above or beneath a runner
//!   path makes the runner load the link's target, which a diff could
//!   change without touching the listed path, so it refuses the run; the
//!   operator lists the target instead.
//!   A base link elsewhere whose target resolves at, above or beneath a
//!   runner path leaves the base as it is, but a change at, above or
//!   beneath such a link, or any path its resolution enters (a folder or
//!   a link on the way, one it leaves again with `..` too), is refused: it
//!   puts other content where a reader of the link found the runner path
//!   (ADR-079, D4). A base link that leaves the workspace by any name but
//!   `workspace` may come back into it through the pod (`/proc`, `/dev`,
//!   a link of the image) at a path the checkout cannot name, so it leaves
//!   no diff on its base judgeable (ADR-088).
//! - **babel-plugin-macros names** (ADR-065 D2's requirement): the plugin
//!   runs in vitest's own process, reads its configuration from the folder
//!   of every file that uses a macro and every folder above it, and loads
//!   every import whose source ends in `macro` as code. No fixed list
//!   holds those folders, so a change at such a name is refused by name,
//!   on every replica, and so is a base link under such a name.
//! - **Transform and build tool configuration names** (ADR-077, D6): swc
//!   takes the `.swcrc` nearest to each file it transforms, svgr
//!   searches for its configuration from the folder of each SVG it
//!   builds and every folder above it, loading a JavaScript one as code,
//!   and vite's library build compiles each file with the `tsconfig.json`
//!   nearest to it, which decides whether a type-only import is kept.
//!   A fix that adds such a file at any depth changes how the tests'
//!   code is transformed or runs code in setup, and no fixed list of
//!   paths names a file the base does not hold, so a change at such a
//!   name is refused by name, on every replica, and so is a base link
//!   there.
//!
//! - **Code-check configuration names** (ADR-075, D1), on a replica that
//!   declares a code check: the linters and the type checker find their
//!   configuration, ignore files and caches by name, in the folder of the files
//!   they check and every folder above it, or nearest to each file. A fix
//!   that adds such a file at any depth switches off what they find
//!   beneath it, and no fixed list of paths can name a file the base does
//!   not hold, so a change at such a name, or at a path through a
//!   `node_modules` folder, is refused by name, and so is a base link
//!   there.
//!
//! - **Links the checkout does not hold** (ADR-121): a sealed dependency
//!   folder, the pod's open and the image may hold symlinks that lead a
//!   lookup into the workspace, and no patch shows them. So a fix may not
//!   change what such a lookup could be led by: no change at a symlink of
//!   the base (**K1**) and no entry where the base has a folder (**K2**),
//!   wherever they are ([`check_link_structure`]). What the open itself
//!   makes is judged after it ([`crate::open_writes`], R7 and R8).
//!
//! Every refusal is a [`JobFailure`] before any pod exists. It names the
//! rule, the change's index and the operator's runner path, never the
//! agent's path or bytes.

use std::collections::{BTreeMap, BTreeSet};

use boneli_app::contract::isolation::WORKSPACE;
use boneli_app::{JobFailure, RelativePath};
use boneli_domain::patch::{MAX_HOPS, MAX_TARGET};
use boneli_domain::{EntryKind, Patch};

use crate::failure;

/// The names babel-plugin-macros 3.1.0 reads its configuration from
/// (its cosmiconfig `searchPlaces`; `package.json` through its
/// `babelMacros` key), in every folder from a file that uses a macro up.
pub(crate) const MACRO_CONFIG_NAMES: [&str; 7] = [
    "package.json",
    ".babel-plugin-macrosrc",
    ".babel-plugin-macrosrc.json",
    ".babel-plugin-macrosrc.yaml",
    ".babel-plugin-macrosrc.yml",
    ".babel-plugin-macrosrc.js",
    "babel-plugin-macros.config.js",
];

/// The file names a transform or build tool finds its configuration by,
/// in the folder of each file it handles or a folder above it (ADR-077,
/// D6), from the pinned versions' source:
///
/// - swc (`@swc/core` 1.15.18 under `@swc/jest` 0.2.39): `.swcrc`, the
///   nearest one to the file it transforms, merged with the inline
///   options (`@swc/jest` calls `transformSync` without `swcrc: false`);
/// - svgr (`@svgr/core` 8.1.0, `cosmiconfig("svgr").search(file)` per
///   SVG, cosmiconfig 8.3.6): its default search places `.svgrrc` with no
///   extension, `.json`, `.yaml`, `.yml`, `.js`, `.ts`, `.cjs`, `.mjs`,
///   and `svgr.config.{js,ts,cjs,mjs}`; those beneath a `.config` folder
///   are [`TOOL_CONFIG_DIR_NAMES`]. `package.json` (its `svgr` key) is
///   refused at any depth already ([`MACRO_CONFIG_NAMES`]).
pub(crate) const TOOL_CONFIG_NAMES: [&str; 13] = [
    ".swcrc",
    ".svgrrc",
    ".svgrrc.json",
    ".svgrrc.yaml",
    ".svgrrc.yml",
    ".svgrrc.js",
    ".svgrrc.ts",
    ".svgrrc.cjs",
    ".svgrrc.mjs",
    "svgr.config.js",
    "svgr.config.ts",
    "svgr.config.cjs",
    "svgr.config.mjs",
];

/// cosmiconfig 8.3.6's search places for svgr beneath a `.config` folder
/// (`.config/svgrrc`, ...): refused there, and so is a change or a base
/// link at a `.config` name itself, which could make such a folder a link
/// to files no name rule sees.
pub(crate) const TOOL_CONFIG_DIR_NAMES: [&str; 8] = [
    "svgrrc",
    "svgrrc.json",
    "svgrrc.yaml",
    "svgrrc.yml",
    "svgrrc.js",
    "svgrrc.ts",
    "svgrrc.cjs",
    "svgrrc.mjs",
];

/// Why `path` is a TypeScript configuration name, if it is:
/// `tsconfig.json`, `jsconfig.json` or `tsconfig.<name>.json` (ADR-077,
/// D6). vite 8.1.6's library build compiles each file with the
/// `tsconfig.json` nearest to it (rolldown 1.1.5, natively), so one added
/// beside a source turns `verbatimModuleSyntax` on there and a type-only
/// import into a real one; another name can be that file's `extends`.
/// The code checks refuse the same names (`check_config_name`).
pub(crate) fn typescript_config_name(last: &str) -> bool {
    last == "tsconfig.json"
        || last == "jsconfig.json"
        || last
            .strip_prefix("tsconfig.")
            .and_then(|rest| rest.strip_suffix(".json"))
            .is_some_and(|middle| !middle.is_empty())
}

/// Why `path` is a name a transform or build tool reads its
/// configuration from, if it is. Exact, as Linux compares names.
pub(crate) fn tool_config_name(path: &str) -> Option<&'static str> {
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap_or(path);
    let parent = parts.next();
    if typescript_config_name(last) {
        return Some(
            "a TypeScript configuration name, which a build compiles the files beside it with",
        );
    }
    if TOOL_CONFIG_NAMES.contains(&last)
        || last == ".config"
        || (parent == Some(".config") && TOOL_CONFIG_DIR_NAMES.contains(&last))
    {
        return Some("a name swc or svgr reads its configuration from");
    }
    None
}

/// The file names the code checks find by name in the folder of a file
/// they check or a folder above it (ADR-075, D1), from the tools' own
/// documentation:
///
/// - Biome 2: `biome.json`, `biome.jsonc`, `.biome.json`, `.biome.jsonc`
///   (nested configurations with `"root": false` apply beneath their
///   folder), and with `vcs.useIgnoreFile` the ignore files `.gitignore`
///   and `.ignore`;
/// - TypeScript: `tsconfig.json` and `jsconfig.json` (`tsc` without `-p`
///   searches the working folder and every folder above it;
///   typescript-eslint's project service takes the nearest one per file);
/// - ESLint 9 and later: `eslint.config.{js,mjs,cjs,ts,mts,cts}`, looked
///   up from each file's folder upwards; ESLint 8's cascading
///   `.eslintrc.{js,cjs,yaml,yml,json}`, `.eslintrc` and `.eslintignore`
///   (`package.json` is refused at any depth already,
///   [`MACRO_CONFIG_NAMES`]);
/// - tool caches the checks trust over the sources: ESLint's `--cache`
///   file `.eslintcache`;
/// - oxlint 1.53 (`oxc_config`'s `OXLINT_CONFIG_FILE_NAMES`):
///   `.oxlintrc.json`, `.oxlintrc.jsonc`, `oxlint.config.ts` and
///   `oxlint.config.mts`, looked up in the working folder for the root
///   configuration and, without `-c`, in every folder of a linted file as
///   a nested one; its ignore file is `.eslintignore`, above (#291,
///   ADR-102 D4);
/// - oxfmt 0.72 (`OXFMT_CONFIG_FILE_NAMES`): `.oxfmtrc.json`,
///   `.oxfmtrc.jsonc`, `oxfmt.config.ts` and `oxfmt.config.mts`, looked up
///   from the working folder upwards and, without `-c`, nested in every
///   folder of a formatted file; `.prettierignore`, read from the working
///   folder; `.editorconfig`, the nearest from the working folder upwards,
///   whose properties fill what the configuration leaves unset.
///
/// Every `tsconfig.<name>.json` and every name ending in `.tsbuildinfo` is
/// refused besides (see [`check_config_name`]): a configuration extends or
/// references the former by path, which the operator lists only when the
/// base holds them, and `tsc` with `incremental` or `composite` takes
/// type information for files whose hashes match from the latter, named
/// after the configuration or `outFile`, so a forged one turns a type
/// error into exit 0.
pub const CHECK_CONFIG_NAMES: [&str; 32] = [
    "biome.json",
    "biome.jsonc",
    ".biome.json",
    ".biome.jsonc",
    ".gitignore",
    ".ignore",
    "tsconfig.json",
    "jsconfig.json",
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "eslint.config.ts",
    "eslint.config.mts",
    "eslint.config.cts",
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.yaml",
    ".eslintrc.yml",
    ".eslintrc.json",
    ".eslintignore",
    ".eslintcache",
    ".oxlintrc.json",
    ".oxlintrc.jsonc",
    "oxlint.config.ts",
    "oxlint.config.mts",
    ".oxfmtrc.json",
    ".oxfmtrc.jsonc",
    "oxfmt.config.ts",
    "oxfmt.config.mts",
    ".prettierignore",
    ".editorconfig",
];

/// Why `path` is a name the code checks read their configuration from,
/// if it is: a name of [`CHECK_CONFIG_NAMES`], a `tsconfig.<name>.json`, a
/// name ending in `.tsbuildinfo`, or a path through a `node_modules` folder,
/// whose packages and `@types` the type checker and the linters resolve
/// before the sealed dependencies. Exact, as Linux compares names. Public
/// so the replica acceptance judges paths by the same rule (#291).
pub fn check_config_name(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or(path);
    let tsconfig = last
        .strip_prefix("tsconfig.")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|middle| !middle.is_empty());
    let build_info = last.ends_with(".tsbuildinfo");
    if CHECK_CONFIG_NAMES.contains(&last) || tsconfig || build_info {
        return Some("a name a code check reads its configuration from");
    }
    if path.split('/').any(|c| c == "node_modules") {
        return Some("a node_modules folder, where a code check resolves packages first");
    }
    None
}

/// Whether `path` is `runner`, beneath it or above it.
pub(crate) fn related(path: &str, runner: &str) -> bool {
    let beneath = |long: &str, short: &str| {
        long.strip_prefix(short)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    path == runner || beneath(path, runner) || beneath(runner, path)
}

/// Whether one path component names a module babel-plugin-macros would
/// load as a macro: it ends in `macro` (an import of `x/macro` or
/// `x.macro` resolves this file or this folder's index), it ends in
/// `macro` once its last extension is removed (`x.macro.ts`, `macro.js`),
/// or once a `.js` or `.cjs` before that extension is removed too (an
/// import of `./macro.js` resolves `macro.js.ts` when no `macro.js`
/// exists), or it holds `.macro.` (`x.macro.cjs`, `x.macro.test.ts`).
/// Exact, as the plugin's pattern and Linux's module resolution are:
/// `Macro` is another name.
pub(crate) fn macro_component(component: &str) -> bool {
    let stem = component
        .rsplit_once('.')
        .map_or(component, |(stem, _)| stem);
    let source = [".js", ".cjs"]
        .iter()
        .find_map(|ext| stem.strip_suffix(ext))
        .unwrap_or(stem);
    component.ends_with("macro")
        || stem.ends_with("macro")
        || source.ends_with("macro")
        || component.contains(".macro.")
}

/// Why `path` is a name babel-plugin-macros loads, if it is.
pub(crate) fn macro_name(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or(path);
    if MACRO_CONFIG_NAMES.contains(&last) {
        return Some("a babel-plugin-macros configuration name");
    }
    if path.split('/').any(macro_component) {
        return Some("a module name babel-plugin-macros loads as a macro");
    }
    None
}

/// The name of the folder the pod mounts the workspace at, in the
/// container's root: `contract::isolation::WORKSPACE` without its `/`.
fn workspace_name() -> &'static str {
    WORKSPACE.strip_prefix('/').unwrap_or(WORKSPACE)
}

/// Why [`resolve_base_link`] gave no path (ADR-079, D4; ADR-088).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unresolved {
    /// The link counts as leading to every runner path: every change at,
    /// above or beneath it or a path its resolution entered is refused. Its
    /// target is a relative one the resolution does not follow with no
    /// `..` or workspace's name left, which stays in the tree (ADR-088,
    /// D2).
    FailsClosed,
    /// The link leaves the workspace by a name other than the workspace's
    /// in the container's root or ends in that root, or the resolution
    /// does not follow a target that is absolute or has a `..` or the
    /// workspace's name left: it may come back into the workspace at a
    /// path the checkout cannot tell (a reader beneath a link to the root
    /// goes on into `proc`), so no fix on this base can be judged
    /// (ADR-088, D1 and D2).
    MayComeBack,
}

/// Whether the components left at a step the resolution does not follow,
/// in the tree, could lead back into the workspace: a `..` (a folder
/// outside the tree may itself be a link, such as `/var/run`, so `x/..` is
/// not `.` there) or the workspace's name.
fn may_come_back<'a>(mut rest: impl Iterator<Item = &'a [u8]>) -> Unresolved {
    if rest.any(|c| c == b".." || c == workspace_name().as_bytes()) {
        Unresolved::MayComeBack
    } else {
        Unresolved::FailsClosed
    }
}

/// The path from the root that the base link at `path` leads to, `""` for
/// the root, resolved by the names alone (ADR-079, D4): from the link's
/// folder, the target's components in order, `..` dropping the last one,
/// and every prefix that is itself one of `links` replaced by its target.
///
/// The pod mounts the tree at [`WORKSPACE`], so a resolution that leaves
/// the root (a `..` with nothing left to drop, or an absolute target)
/// stands in the container's root, where `..` stays put and the name of
/// the workspace's folder enters the tree again at its root. The
/// resolution then goes on as before: `/workspace/cfg/../.env` and
/// `../../../workspace/cfg/../.env` enter `cfg` as `cfg/../.env` does.
///
/// Every path the resolution enters, a folder it later leaves with `..`
/// and a link it replaces by its target included, is given to `entered`
/// as it is entered: another entry at one of them, or above one, sends a
/// reader of the link elsewhere. Nothing keeps them, so a long chain of
/// long targets costs its bytes, not their square.
///
/// An `Err` is a link the checkout cannot resolve: one that takes any
/// other name in the container's root or ends there (it reads outside the
/// workspace, where the checkout says nothing of what it finds), a target
/// that is not UTF-8 or longer than [`MAX_TARGET`], and a link past the
/// [`MAX_HOPS`] a resolution on Linux follows, the first one included.
/// The paths it entered before were given to `entered` all the same.
///
/// - Any other name in the container's root is
///   [`Unresolved::MayComeBack`] (ADR-088, D1): the pod's `/proc`
///   (`/proc/self/cwd/cfg`), its `/dev` links into `/proc/self/fd`, its
///   writable `/tmp` and `/dev/shm` and every link of the image may lead
///   back into the workspace at a point the checkout cannot tell, so no
///   change can be ruled out. So is a target that is not followed and is
///   absolute.
/// - A target that is not followed and is relative is
///   [`Unresolved::MayComeBack`] when the components still to resolve at
///   that step, its own included, hold a `..` or the workspace's name,
///   else [`Unresolved::FailsClosed`]: it stays in the tree.
/// - A target that ends in the container's root with nothing left
///   (`/`, `/workspace/..`, `..` at the tree's root) is
///   [`Unresolved::MayComeBack`] (ADR-088, D2): a reader of a path beneath
///   the link takes any name of that root, `proc` included, so the link
///   gives readers what a link to `/proc/self/cwd` gives them.
fn resolve_base_link(
    path: &str,
    links: &BTreeMap<&str, &[u8]>,
    mut entered: impl FnMut(&str),
) -> Result<String, Unresolved> {
    // Whether the target is absolute, and its components, the next last.
    let components = |target| -> Option<(bool, Vec<&str>)> {
        let target: &[u8] = target;
        if target.len() > MAX_TARGET {
            return None;
        }
        let text = core::str::from_utf8(target).ok()?;
        Some((text.starts_with('/'), text.split('/').rev().collect()))
    };
    // A target that is not followed: absolute, it leaves the workspace
    // (ADR-088, D1); relative, the components still pending and its own,
    // read as bytes, decide.
    let rest = |pending: &[&str], target: &[u8]| {
        if target.starts_with(b"/") {
            return Unresolved::MayComeBack;
        }
        may_come_back(
            pending
                .iter()
                .map(|c| c.as_bytes())
                .chain(target.split(|b| *b == b'/')),
        )
    };
    let parent = |at: &mut String| at.truncate(at.rfind('/').unwrap_or(0));
    let Some(target) = links.get(path) else {
        return Err(Unresolved::FailsClosed);
    };
    // `None` is the container's root, above the workspace.
    let mut at = Some(String::from(path));
    if let Some(at) = at.as_mut() {
        parent(at);
    }
    let Some((absolute, mut pending)) = components(target) else {
        return Err(rest(&[], target));
    };
    if absolute {
        at = None;
    }
    let mut hops = 1;
    while let Some(component) = pending.pop() {
        let Some(inside) = at.as_mut() else {
            match component {
                "" | "." | ".." => {}
                name if name == workspace_name() => at = Some(String::new()),
                // The pod may hold a way back under any other name.
                _ => return Err(Unresolved::MayComeBack),
            }
            continue;
        };
        match component {
            "" | "." => {}
            ".." if inside.is_empty() => at = None,
            ".." => parent(inside),
            name => {
                if !inside.is_empty() {
                    inside.push('/');
                }
                inside.push_str(name);
                entered(inside);
                if let Some(target) = links.get(inside.as_str()) {
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Err(rest(&pending, target));
                    }
                    let Some((absolute, more)) = components(target) else {
                        return Err(rest(&pending, target));
                    };
                    pending.extend(more);
                    if absolute {
                        at = None;
                    } else {
                        parent(inside);
                    }
                }
            }
        }
    }
    // Ended in the container's root: a path beneath the link takes any
    // name there (ADR-088, D2).
    at.ok_or(Unresolved::MayComeBack)
}

/// Checks every change and every base link of `patch` (the diff called
/// `diff` in the detail) against the runner paths, the macro names and the
/// transform and build tool configuration names, and every change against
/// the base links that lead to a runner path; a base link that leaves the
/// workspace refuses every diff (ADR-088). The replica acceptance runs it
/// on a replica's own base with no change, which must pass (ADR-088, D4).
pub fn check(diff: &str, patch: &Patch, runner: &[RelativePath]) -> Result<(), JobFailure> {
    for (index, change) in patch.changes.iter().enumerate() {
        if let Some(r) = runner.iter().find(|r| related(&change.path, r.as_str())) {
            return Err(failure(
                diff,
                &format!(
                    "change {index} is at, above or beneath the runner path {:?}, which the \
                     test runner loads besides the tests, so no diff under verification may \
                     touch it",
                    r.as_str()
                ),
            ));
        }
        if let Some(why) = macro_name(&change.path) {
            return Err(failure(
                diff,
                &format!(
                    "change {index} is at {why}, which runs in the test runner's process, so \
                     no diff under verification may touch it"
                ),
            ));
        }
        if let Some(why) = tool_config_name(&change.path) {
            return Err(failure(
                diff,
                &format!(
                    "change {index} is at {why}, which decides how the tests' code is \
                     transformed or runs in setup, so no diff under verification may touch it"
                ),
            ));
        }
    }
    for (index, link) in patch.base_links.iter().enumerate() {
        if let Some(r) = runner.iter().find(|r| related(&link.path, r.as_str())) {
            return Err(failure(
                diff,
                &format!(
                    "symlink {index} of the base is at, above or beneath the runner path {:?}, \
                     so the runner loads a target no runner path names; the replica \
                     configuration must list the link's target instead",
                    r.as_str()
                ),
            ));
        }
        if let Some(why) = macro_name(&link.path) {
            return Err(failure(
                diff,
                &format!(
                    "symlink {index} of the base is at {why}, so the runner's process loads a \
                     target the name rule never sees; the repository cannot be verified with it"
                ),
            ));
        }
        if let Some(why) = tool_config_name(&link.path) {
            return Err(failure(
                diff,
                &format!(
                    "symlink {index} of the base is at {why}, so a tool reads a target the \
                     name rule never sees; the repository cannot be verified with it"
                ),
            ));
        }
    }
    let links: BTreeMap<&str, &[u8]> = patch
        .base_links
        .iter()
        .map(|l| (l.path.as_str(), l.target.as_slice()))
        .collect();
    for (number, link) in patch.base_links.iter().enumerate() {
        // The first change at, above or beneath the link or a path its
        // resolution enters.
        let mut first = patch
            .changes
            .iter()
            .position(|c| related(&c.path, &link.path));
        let target = resolve_base_link(&link.path, &links, |on_the_way| {
            let limit = first.unwrap_or(patch.changes.len());
            if let Some(index) = patch.changes[..limit]
                .iter()
                .position(|c| related(&c.path, on_the_way))
            {
                first = Some(index);
            }
        });
        // A link that may come back into the workspace by a way the
        // checkout cannot show leaves no fix on this base judgeable.
        if let (Err(Unresolved::MayComeBack), Some(r)) = (&target, runner.first()) {
            return Err(failure(
                diff,
                &format!(
                    "symlink {number} of the base, {:?}, leaves the workspace: it ends in the \
                     container's root or steps into a name there other than {:?}, where the pod \
                     may hold a way back in, or its target cannot be followed with `..`, {:?} or \
                     `/` still to come; so it may come back into the workspace and lead to the runner path \
                     {:?} by a way the check cannot see, and no diff on this base can be judged \
                     (ADR-079 D4, ADR-088)",
                    link.path,
                    workspace_name(),
                    workspace_name(),
                    r.as_str()
                ),
            ));
        }
        // The root is above every runner path, and a link that cannot be
        // resolved counts as leading to each of them.
        let leads_to = |r: &&RelativePath| match target.as_deref() {
            Err(_) | Ok("") => true,
            Ok(target) => related(target, r.as_str()),
        };
        let Some(r) = runner.iter().find(leads_to) else {
            continue;
        };
        if let Some(index) = first {
            return Err(failure(
                diff,
                &format!(
                    "change {index} is at, above or beneath symlink {number} of the base or a \
                     path its resolution goes through, and the symlink {} the runner path {:?}, \
                     so no diff under verification may touch it (ADR-079, D4)",
                    if target.is_ok() {
                        "leads to"
                    } else {
                        "cannot be resolved within the workspace and so may lead to"
                    },
                    r.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// On a replica that declares a code check: refuses every change and
/// every base link of `patch` (the diff called `diff` in the detail) at a
/// code-check configuration name (ADR-075, D1).
pub(crate) fn check_config_names(diff: &str, patch: &Patch) -> Result<(), JobFailure> {
    for (index, change) in patch.changes.iter().enumerate() {
        if let Some(why) = check_config_name(&change.path) {
            return Err(failure(
                diff,
                &format!(
                    "change {index} is at {why}, so it decides what the lint or the type \
                     check finds, and no diff under verification may touch it"
                ),
            ));
        }
    }
    for (index, link) in patch.base_links.iter().enumerate() {
        if let Some(why) = check_config_name(&link.path) {
            return Err(failure(
                diff,
                &format!(
                    "symlink {index} of the base is at {why}, so a code check reads a target \
                     the name rule never sees; the repository cannot be verified with it"
                ),
            ));
        }
    }
    Ok(())
}

/// Refuses a fix that could lead a link the checkout does not hold to
/// other code (ADR-121, D1): one with a change at a symlink of the base
/// (K1) or with an entry where the base has a folder (K2).
///
/// Every other step of a lookup that such a link starts or passes is the
/// same with the fix as on the base, or gone: the image, the sealed layers
/// and the kernel's own links are not the fix's, and R7 and R8 of
/// [`crate::open_writes`] hold the open to pod B's links and folders. So
/// the lookup ends where it ended on the base, or fails, and [`check`]
/// keeps the runner paths it can end at from changing.
///
/// A symlink at a name the base lacks and a file of the base that becomes
/// one pass: no lookup went through either. With no runner path nothing is
/// refused, as in [`check`].
pub fn check_link_structure(
    diff: &str,
    patch: &Patch,
    runner: &[RelativePath],
) -> Result<(), JobFailure> {
    if runner.is_empty() {
        return Ok(());
    }
    if let Some(index) = changed_base_link(patch) {
        return Err(failure(
            diff,
            &format!(
                "change {index} is at a symlink of the base, and a link the checkout does not \
                 hold may lead the test runner through it, so no diff under verification may \
                 change, remove or replace it (ADR-121, K1)"
            ),
        ));
    }
    if let Some(index) = replaced_folder(patch) {
        return Err(failure(
            diff,
            &format!(
                "change {index} puts an entry where the base has a folder, and a link the \
                 checkout does not hold may lead the test runner through that folder, so no \
                 diff under verification may replace it (ADR-121, K2)"
            ),
        ));
    }
    Ok(())
}

/// The first change at a symlink of the base (K1).
pub(crate) fn changed_base_link(patch: &Patch) -> Option<usize> {
    let links: BTreeSet<&str> = patch.base_links.iter().map(|l| l.path.as_str()).collect();
    patch.changes.iter().position(|c| {
        links.contains(c.path.as_str())
            || c.before
                .as_ref()
                .is_some_and(|e| e.kind == EntryKind::Symlink)
    })
}

/// The first change that puts an entry where the base has a folder (K2):
/// an entry takes the place of a folder only when everything beneath it
/// goes, so another change beneath the path has a `before` side.
pub(crate) fn replaced_folder(patch: &Patch) -> Option<usize> {
    let held: BTreeSet<&str> = patch
        .changes
        .iter()
        .filter(|c| c.before.is_some())
        .map(|c| c.path.as_str())
        .collect();
    patch.changes.iter().position(|c| {
        // Not the neighbour in byte order: `a-b` is between `a` and `a/x`.
        let beneath = format!("{}/", c.path);
        c.after.is_some()
            && held
                .range(beneath.as_str()..)
                .next()
                .is_some_and(|p| p.starts_with(&beneath))
    })
}

#[cfg(test)]
mod tests {
    use boneli_domain::{BaseLink, Change, Entry};

    use super::*;

    #[test]
    fn related_paths() {
        assert!(related("a/b", "a/b"));
        assert!(related("a/b/c", "a/b"));
        assert!(related("a", "a/b"));
        assert!(!related("a/bc", "a/b"));
        assert!(!related("a/b", "a/bc"));
        assert!(!related("ab", "a"));
    }

    #[test]
    fn macro_components() {
        for yes in [
            "macro",
            "x.macro",
            "macro.js",
            "x.macro.ts",
            "lingui-macro.tsx",
            "a.macro.test.ts",
            "macro.js.js",
            "macro.cjs.ts",
            "x-macro.js.tsx",
        ] {
            assert!(macro_component(yes), "{yes}");
        }
        for no in [
            "macros",
            "Macro.ts",
            "macrology.ts",
            "x.ts",
            "",
            "macro.ts.js",
            "macro.mjs.js",
            "macros.js.js",
        ] {
            assert!(!macro_component(no), "{no}");
        }
    }

    /// `check` on one change at `path` of a base that holds `links`, with
    /// the runner paths `runner`.
    fn at(path: &str, links: &[(&str, &[u8])], runner: &[&str]) -> Result<(), String> {
        on_base(&["aa/first.ts", path, "zz/last.ts"], links, runner)
    }

    /// `check` on the changes at `paths` of a base that holds `links`,
    /// sorted by path as `Git::patch_between` gives them, with the runner
    /// paths `runner`.
    fn on_base(paths: &[&str], links: &[(&str, &[u8])], runner: &[&str]) -> Result<(), String> {
        let mut base_links: Vec<BaseLink> = links
            .iter()
            .map(|(path, target)| BaseLink {
                path: String::from(*path),
                target: target.to_vec(),
            })
            .collect();
        base_links.sort_by(|a, b| a.path.cmp(&b.path));
        let patch = Patch {
            changes: paths.iter().map(|p| change(p)).collect(),
            base_links,
        };
        let runner: Vec<RelativePath> = runner
            .iter()
            .map(|p| RelativePath::parse(p).expect("fixed path"))
            .collect();
        check("the fix", &patch, &runner).map_err(|f| String::from(f.detail()))
    }

    /// How the detail of a base link that leaves the workspace ends.
    const NO_DIFF: &str = "no diff on this base can be judged (ADR-079 D4, ADR-088)";

    /// The base link `leaving` of a base that holds `links` leaves the
    /// workspace (ADR-088, D1): it resolves to `MayComeBack`, and `check`
    /// refuses a change elsewhere, a change at the link and a diff that
    /// changes nothing alike, naming the link as the first of the base that
    /// leaves; with no runner paths nothing is refused.
    fn leaves(leaving: &str, links: &[(&str, &[u8])], runner: &[&str]) {
        let shown: Vec<String> = links
            .iter()
            .map(|(p, t)| format!("{p} -> {}", String::from_utf8_lossy(t)))
            .collect();
        let resolved: BTreeMap<&str, &[u8]> = links.iter().copied().collect();
        assert_eq!(
            resolve_base_link(leaving, &resolved, |_| {}),
            Err(Unresolved::MayComeBack),
            "{shown:?}"
        );
        let mut sorted: Vec<&str> = links.iter().map(|(p, _)| *p).collect();
        sorted.sort_unstable();
        let number = sorted.iter().position(|p| *p == leaving).expect("listed");
        for paths in [&["zz/unrelated.ts"][..], &[leaving], &[]] {
            let detail = on_base(paths, links, runner).expect_err("refused");
            assert!(
                detail.starts_with(&format!(
                    "the fix: symlink {number} of the base, {leaving:?}, leaves the workspace"
                )),
                "{shown:?}: {detail}"
            );
            assert!(detail.ends_with(NO_DIFF), "{shown:?}: {detail}");
        }
        assert_eq!(
            on_base(&["zz/unrelated.ts"], links, &[]),
            Ok(()),
            "{shown:?}"
        );
    }

    /// The base of #316: `p/q/l` comes back into the workspace by
    /// `target`, and in the workspace `a/b` reads `y` by way of the links
    /// `a -> x` and `x/b -> ../y`.
    fn way_back(target: &[u8]) -> [(&str, &[u8]); 3] {
        [("a", b"x"), ("p/q/l", target), ("x/b", b"../y")]
    }

    fn change(path: &str) -> Change {
        Change {
            path: String::from(path),
            before: None,
            after: None,
        }
    }

    /// Refused by the base-link rule: the change's index, the link's and
    /// the runner path are named, the agent's path is not.
    fn refused(path: &str, links: &[(&str, &[u8])], runner: &[&str]) {
        let detail = at(path, links, runner).expect_err("refused");
        assert!(detail.starts_with("the fix: change 1 is at"), "{detail}");
        assert!(detail.contains("(ADR-079, D4)"), "{detail}");
        assert!(detail.contains(&format!("{:?}", runner[0])), "{detail}");
    }

    /// Cal.diy's own link and its runner path.
    const ENV_LINK: (&str, &[u8]) = ("packages/prisma/.env", b"../../.env");

    #[test]
    fn change_at_a_base_link_into_a_runner_path_is_refused() {
        refused("packages/prisma/.env", &[ENV_LINK], &[".env"]);
        // Beneath it (the link replaced by a folder) and above it (its
        // folder replaced by a file or a link).
        refused("packages/prisma/.env/x", &[ENV_LINK], &[".env"]);
        refused("packages/prisma", &[ENV_LINK], &[".env"]);
        // Beside it, and a name that starts with it.
        for beside in ["packages/prisma/schema.prisma", "packages/prisma/.env2"] {
            assert_eq!(at(beside, &[ENV_LINK], &[".env"]), Ok(()), "{beside}");
        }
        // The link's target above and beneath a runner path.
        refused("x/cfg", &[("x/cfg", b"../setup")], &["setup/vitest.ts"]);
        refused("x/cfg", &[("x/cfg", b"../.config/a/b")], &[".config"]);
    }

    /// Cal.diy's other six links resolve to no runner path.
    #[test]
    fn change_at_an_unrelated_base_link_passes() {
        for (link, target) in [
            (".claude/rules", &b"../agents/rules"[..]),
            (".claude/skills", b"../agents/skills"),
            (".cursor/rules", b"../agents/rules"),
            (".cursor/skills", b"../agents/skills"),
            ("CLAUDE.md", b"AGENTS.md"),
            ("specs/_templates/CLAUDE.md", b"AGENTS.md"),
        ] {
            assert_eq!(
                at(
                    link,
                    &[ENV_LINK, (link, target)],
                    &[".env", "vitest.config.ts"]
                ),
                Ok(()),
                "{link}"
            );
        }
    }

    #[test]
    fn base_link_rule_with_no_runner_paths_refuses_nothing() {
        for target in [
            &b"../../.env"[..],
            b"/workspace/.env",
            b"\xff",
            b"../../../x",
            b".",
            b"/proc/self/cwd/cfg",
            b"/usr/lib/x",
        ] {
            let links = [("packages/prisma/.env", target)];
            assert_eq!(at("packages/prisma/.env", &links, &[]), Ok(()));
        }
    }

    #[test]
    fn lookalike_link_target_is_not_a_runner_path() {
        let links = [("packages/prisma/.env", "../../.e\u{200B}nv".as_bytes())];
        assert_eq!(at("packages/prisma/.env", &links, &[".env"]), Ok(()));
        let links = [("packages/prisma/.env", &b"../../.env "[..])];
        assert_eq!(at("packages/prisma/.env", &links, &[".env"]), Ok(()));
    }

    #[test]
    fn base_link_target_forms_normalize() {
        for target in [
            "./.env",
            ".//.env",
            "x/../.env",
            ".env/",
            "./x/y/../.././.env//",
        ] {
            refused("link", &[("link", target.as_bytes())], &[".env"]);
        }
    }

    #[test]
    fn base_link_to_the_root_is_above_every_runner_path() {
        refused("here", &[("here", b".")], &["setup/vitest.ts"]);
        refused("a/b/up", &[("a/b/up", b"../..")], &["setup/vitest.ts"]);
        refused("a/b/up", &[("a/b/up", b"../../")], &["setup/vitest.ts"]);
    }

    /// A `..` with nothing left to pop stands in the container's root (the
    /// pod mounts the tree at `/workspace`): a name other than `workspace`
    /// after it leaves the workspace, at the first component, after others
    /// and through another link (ADR-088, D1); so does a target that ends
    /// there (D2).
    #[test]
    fn base_link_escaping_the_root() {
        let runner = &["setup/vitest.ts"];
        for target in ["../../../x", "../../../workspace/../x"] {
            leaves(
                "packages/x/cfg",
                &[("packages/x/cfg", target.as_bytes())],
                runner,
            );
        }
        leaves("a/l", &[("a/l", b"../m/y"), ("m", b"../out")], runner);
        leaves(
            "packages/x/cfg",
            &[("packages/x/cfg", b"x/../../../..")],
            runner,
        );
        leaves("top", &[("top", b"..")], runner);
    }

    #[test]
    fn base_link_with_absolute_target_leaves_no_fix_judgeable() {
        let runner = &["setup/vitest.ts"];
        leaves("a/l", &[("a/l", b"/etc/.env")], runner);
        leaves("a/l", &[("a/l", b"/workspace2/.env")], runner);
        leaves("a/l", &[("a/l", b"../m"), ("m", b"/etc")], runner);
    }

    /// The links of the review's case: `cfg` a link of the base, and a
    /// link that comes back into the workspace and goes through it.
    fn reentering(target: &'static [u8]) -> [(&'static str, &'static [u8]); 2] {
        [("cfg", b"real"), ("p/q/l", target)]
    }

    /// The forms that leave the root and come back in at the workspace.
    const REENTERING: [&[u8]; 5] = [
        b"/workspace/cfg/../.env",
        b"../../../workspace/cfg/../.env",
        b"//workspace/./cfg/../.env",
        b"../../../../../workspace/cfg/../.env",
        b"/../workspace/cfg/../.env",
    ];

    #[test]
    fn base_link_reentering_the_workspace_is_followed() {
        for target in REENTERING {
            let links = reentering(target);
            let shown = String::from_utf8_lossy(target);
            // A fix that sends `cfg` elsewhere and adds a file beside the
            // new target changes what the link reads.
            refused("cfg", &links, &[".env"]);
            refused("real", &links, &[".env"]);
            // Where it leads is known: only a change on its way is refused.
            assert_eq!(at("other", &links, &[".env"]), Ok(()), "{shown}");
            assert_eq!(at("cfg", &links, &["setup/vitest.ts"]), Ok(()), "{shown}");
            let mut entered = Vec::new();
            let links = links.into_iter().collect();
            let target = resolve_base_link("p/q/l", &links, |p| entered.push(p.to_owned()));
            assert_eq!(target.as_deref(), Ok(".env"), "{shown}");
            assert_eq!(entered, ["cfg", "real", ".env"], "{shown}");
        }
    }

    #[test]
    fn review_case_with_a_retargeted_link_is_refused() {
        // The base links of the review, and the fix it describes: `cfg`
        // sent to `evil/sub` and `evil/.env` added.
        for target in REENTERING {
            let base = reentering(target);
            let patch = Patch {
                changes: vec![change("cfg"), change("evil/.env")],
                base_links: base
                    .iter()
                    .map(|(path, target)| BaseLink {
                        path: String::from(*path),
                        target: target.to_vec(),
                    })
                    .collect(),
            };
            let runner = [RelativePath::parse(".env").expect("fixed path")];
            let detail = check("the fix", &patch, &runner).expect_err("refused");
            let detail = detail.detail();
            assert!(
                detail.starts_with("the fix: change 0 is at, above or beneath symlink 1"),
                "{detail}"
            );
        }
    }

    #[test]
    fn workspace_itself_is_the_root() {
        for target in [&b"/workspace"[..], b"/workspace/", b"../../../workspace"] {
            refused("p/q/l", &[("p/q/l", target)], &["setup/vitest.ts"]);
            let links = [("p/q/l", target)].into_iter().collect();
            assert_eq!(
                resolve_base_link("p/q/l", &links, |_| {}).as_deref(),
                Ok("")
            );
        }
    }

    #[test]
    fn escape_after_a_reentry_leaves_after_what_it_entered() {
        // In through the workspace, through `cfg`, out again past it: a
        // name after that leaves the workspace, and so does the root
        // itself (ADR-088, D2); the paths entered before are still given.
        for target in [&b"/workspace/cfg/../../etc"[..], b"/workspace/cfg/../.."] {
            let links = reentering(target);
            leaves("p/q/l", &links, &["setup/vitest.ts"]);
            let mut entered = Vec::new();
            let links = links.into_iter().collect();
            assert_eq!(
                resolve_base_link("p/q/l", &links, |p| entered.push(p.to_owned())),
                Err(Unresolved::MayComeBack)
            );
            assert_eq!(entered, ["cfg", "real"]);
        }
    }

    #[test]
    fn other_names_in_the_container_root_leave_no_fix_judgeable() {
        for target in [
            &b"/workspace2/cfg"[..],
            b"/Workspace/cfg",
            b"/proc/self/cwd/cfg",
            b"../../../workspace.d/cfg",
            b"/usr/lib/x",
            b"../../../usr/lib/x/",
        ] {
            let links = reentering(target);
            let shown = String::from_utf8_lossy(target);
            let mut entered = Vec::new();
            let resolved: BTreeMap<_, _> = links.into_iter().collect();
            assert_eq!(
                resolve_base_link("p/q/l", &resolved, |p| entered.push(p.to_owned())),
                Err(Unresolved::MayComeBack),
                "{shown}"
            );
            assert!(entered.is_empty(), "{shown}: {entered:?}");
            // Nothing entered, and still no change can be judged.
            leaves("p/q/l", &links, &["setup/vitest.ts"]);
        }
    }

    /// Bases whose link `p/q/l` leaves the workspace by a name the check
    /// does not follow and may come back into it after that name: the
    /// review's three forms, `..` not first after the name, the
    /// workspace's name alone, `..` alone, the rest of an outer target
    /// after a link in the middle, and a target that is not UTF-8.
    fn coming_back() -> Vec<Vec<(&'static str, &'static [u8])>> {
        let base = |target: &'static [u8]| vec![("cfg", &b"real"[..]), ("p/q/l", target)];
        vec![
            base(b"/tmp/../workspace/cfg/../.env"),
            base(b"/etc/../workspace/cfg/../.env"),
            base(b"../../../tmp/../workspace/cfg/../.env"),
            base(b"/tmp/x/../../workspace/cfg/../.env"),
            base(b"../../../tmp/workspace/cfg"),
            base(b"/opt/app/../cfg"),
            base(b"/tmp/\xff/../workspace/cfg"),
            vec![
                ("cfg", b"real"),
                ("m", b"/tmp"),
                ("p/q/l", b"../../m/../workspace/cfg/../.env"),
            ],
            vec![
                ("cfg", b"real"),
                ("m", b"/tmp/\xff"),
                ("p/q/l", b"../../m/../workspace/cfg/../.env"),
            ],
        ]
    }

    #[test]
    fn rest_past_the_hop_limit_is_read_too() {
        // `l` and 40 links `c01` .. `c40`: the 41st substitution is not
        // followed, and `l`'s own `../workspace/cfg` is still to resolve.
        let names: Vec<String> = (1..=41).map(|k| format!("c{k:02}")).collect();
        let mut links: BTreeMap<&str, &[u8]> = names
            .windows(2)
            .map(|pair| (pair[0].as_str(), pair[1].as_bytes()))
            .collect();
        links.insert("p/q/l", b"../../c01/../workspace/cfg");
        assert_eq!(
            resolve_base_link("p/q/l", &links, |_| {}),
            Err(Unresolved::MayComeBack)
        );
        links.insert("p/q/l", b"../../c01/x");
        assert_eq!(
            resolve_base_link("p/q/l", &links, |_| {}),
            Err(Unresolved::FailsClosed)
        );
    }

    #[test]
    fn base_link_that_may_come_back_leaves_no_fix_judgeable() {
        let runner = [RelativePath::parse(".env").expect("fixed path")];
        for links in coming_back() {
            let resolved: BTreeMap<_, _> = links.iter().copied().collect();
            assert_eq!(
                resolve_base_link("p/q/l", &resolved, |_| {}),
                Err(Unresolved::MayComeBack),
                "{links:?}"
            );
            // `m -> /tmp` leaves the workspace itself (ADR-088, D1) and
            // comes first, so it is the link named.
            let named = if links.iter().any(|(p, _)| *p == "m") {
                "m"
            } else {
                "p/q/l"
            };
            let number = links.iter().position(|(p, _)| *p == named).expect("l");
            let base_links: Vec<BaseLink> = links
                .iter()
                .map(|(path, target)| BaseLink {
                    path: String::from(*path),
                    target: target.to_vec(),
                })
                .collect();
            // Nothing near the link, and nothing at all.
            for changes in [vec![change("zz/unrelated.ts")], Vec::new()] {
                let patch = Patch {
                    changes,
                    base_links: base_links.clone(),
                };
                let detail = check("the fix", &patch, &runner).expect_err("refused");
                let detail = detail.detail();
                assert!(
                    detail.starts_with(&format!(
                        "the fix: symlink {number} of the base, {named:?}, leaves the workspace"
                    )),
                    "{detail}"
                );
                assert!(detail.ends_with(NO_DIFF), "{detail}");
            }
            // With no runner paths nothing can be reached.
            let patch = Patch {
                changes: vec![change("cfg")],
                base_links,
            };
            assert_eq!(
                check("the fix", &patch, &[]).map_err(|f| String::from(f.detail())),
                Ok(())
            );
        }
    }

    /// The way back of #316: `p/q/l` leaves by `proc` and comes back
    /// through the reader's working folder, the workspace's root, where
    /// `a/b` reads `y`; a fix that retargets `a` changes what it reads
    /// though `a` is not related to `y`. No path it enters after `proc`
    /// can be named, so no fix on this base is judged, one that changes
    /// nothing included, and the detail echoes no byte of the target.
    #[test]
    fn proc_cwd_way_back_leaves_no_fix_judgeable() {
        let links = way_back(b"/proc/self/cwd/a/b");
        leaves("p/q/l", &links, &["y"]);
        for paths in [&["a"][..], &["zz/unrelated.ts"], &[]] {
            let detail = on_base(paths, &links, &["y"]).expect_err("refused");
            assert!(
                detail
                    .starts_with("the fix: symlink 1 of the base, \"p/q/l\", leaves the workspace"),
                "{detail}"
            );
            assert!(!detail.contains("proc"), "{detail}");
        }
        let detail =
            on_base(&["a"], &way_back(b"/proc/self/cwd/zz9/b"), &["y"]).expect_err("refused");
        assert!(!detail.contains("zz9"), "{detail}");
        // The same way inside the tree is followed: the fix at `a` is on it.
        let detail = on_base(&["a"], &way_back(b"../../a/b"), &["y"]).expect_err("refused");
        assert!(
            detail.starts_with("the fix: change 0 is at, above or beneath symlink 1"),
            "{detail}"
        );
    }

    /// Every `/proc` link to a working folder, a root or a descriptor may
    /// come back; `/proc/self/root/workspace/...` came back on main already.
    #[test]
    fn proc_forms_leave_no_fix_judgeable() {
        for target in [
            &b"/proc/self/cwd/a/b"[..],
            b"/proc/thread-self/cwd/a/b",
            b"/proc/1/cwd/a/b",
            b"/proc/self/fd/3/a/b",
            b"/proc/self/task/1/cwd/a/b",
            b"//proc//self/./cwd/a/b",
            b"/proc/self/root/workspace/a/b",
        ] {
            leaves("p/q/l", &way_back(target), &["y"]);
        }
    }

    /// The pod's `/dev` links into `/proc/self/fd`, and its `/tmp` and
    /// `/dev/shm` are writable: no device node is excepted either.
    #[test]
    fn dev_names_leave_no_fix_judgeable() {
        for target in [
            &b"/dev/fd/3/a/b"[..],
            b"/dev/stdin/a/b",
            b"/dev/stdout/a/b",
            b"/dev/stderr/a/b",
            b"/dev/null",
            b"/dev/shm/x/a/b",
            b"/tmp/x/a/b",
        ] {
            leaves("p/q/l", &way_back(target), &["y"]);
        }
    }

    /// A name of the image may itself be a link into `/workspace`, and the
    /// checkout does not hold the image (#316, AC 2).
    #[test]
    fn image_names_leave_no_fix_judgeable() {
        for target in [
            &b"/usr/lib/x"[..],
            b"/app/a/b",
            b"/opt/app/a/b",
            b"../../../usr/lib/x/",
        ] {
            leaves("p/q/l", &way_back(target), &["y"]);
        }
    }

    /// A link leaves after a re-entry, after entering a path, as the first
    /// link of a chain and as the last one.
    #[test]
    fn way_back_after_reentry_or_through_a_chain_leaves_no_fix_judgeable() {
        leaves(
            "p/q/l",
            &way_back(b"/workspace/../proc/self/cwd/a/b"),
            &["y"],
        );
        leaves(
            "p/q/l",
            &reentering(b"/workspace/cfg/../../etc"),
            &["setup/vitest.ts"],
        );
        // `m` leaves on its own and is named first; `p/q/l` leaves through it.
        let links = [
            ("a", &b"x"[..]),
            ("m", b"/proc/self"),
            ("p/q/l", b"../../m/cwd/a/b"),
            ("x/b", b"../y"),
        ];
        leaves("m", &links, &["y"]);
        let resolved: BTreeMap<_, _> = links.into_iter().collect();
        assert_eq!(
            resolve_base_link("p/q/l", &resolved, |_| {}),
            Err(Unresolved::MayComeBack)
        );
        leaves(
            "a/l",
            &[("a/l", b"../m/y"), ("m", b"../out")],
            &["setup/vitest.ts"],
        );
    }

    /// Only the exact name `workspace` enters the tree again; every other
    /// name leaves it, so a look-alike gains nothing.
    #[test]
    fn workspace_lookalikes_leave_no_fix_judgeable() {
        for target in [
            "/Workspace/a",
            "/workspace2/a",
            "/workspace\u{200B}/a",
            "/\u{FF57}orkspace/a",
            "/workspace /a",
            "/ workspace/a",
            "/workspace\t/a",
            "/workspace.d/a",
            "/.../a",
        ] {
            leaves("p/q/l", &way_back(target.as_bytes()), &["y"]);
        }
        let links: BTreeMap<_, _> = way_back(b"/workspace/a/b").into_iter().collect();
        assert_eq!(
            resolve_base_link("p/q/l", &links, |_| {}).as_deref(),
            Ok("y")
        );
    }

    /// A target the resolution does not follow leaves the workspace when it
    /// is absolute; a relative one with no `..` stays in the tree and fails
    /// closed. Both sides of the 4,095-byte bound and of the 40th hop give
    /// the same verdict for an absolute target.
    #[test]
    fn unfollowable_absolute_targets_leave_no_fix_judgeable() {
        let runner = &["setup/vitest.ts"];
        let one = |target: &[u8]| {
            let links: BTreeMap<&str, &[u8]> = [("l", target)].into_iter().collect();
            resolve_base_link("l", &links, |_| {})
        };
        leaves("l", &[("l", b"/proc/self/cwd/\xff")], runner);
        assert_eq!(one(b"x\xff"), Err(Unresolved::FailsClosed));
        let padded = |bytes: usize| {
            let mut t = String::from("/usr/lib/");
            while t.len() < bytes {
                t.push('x');
            }
            t
        };
        let (fits, long) = (padded(4095), padded(4096));
        assert_eq!((fits.len(), long.len()), (4095, 4096));
        leaves("l", &[("l", fits.as_bytes())], runner);
        leaves("l", &[("l", long.as_bytes())], runner);
        // `l` and the links `c01` .. `c40`, each to the next and `c40` to
        // `last`: from `c01`, `c40` is the 41st substitution, so `last` is
        // not followed; from `c02` it is the 40th.
        let names: Vec<String> = (1..=40).map(|k| format!("c{k:02}")).collect();
        for (last, past, at_40) in [
            (
                &b"/proc/self/cwd/a"[..],
                Unresolved::MayComeBack,
                Err(Unresolved::MayComeBack),
            ),
            (b"x", Unresolved::FailsClosed, Ok(String::from("x"))),
        ] {
            let mut links: BTreeMap<&str, &[u8]> = names
                .windows(2)
                .map(|pair| (pair[0].as_str(), pair[1].as_bytes()))
                .collect();
            links.insert("c40", last);
            links.insert("l", b"c01");
            assert_eq!(resolve_base_link("l", &links, |_| {}), Err(past));
            links.insert("l", b"c02");
            assert_eq!(resolve_base_link("l", &links, |_| {}), at_40);
        }
    }

    /// A target that ends in the container's root with nothing pending
    /// leaves the workspace too (ADR-088, D2): a reader of a path beneath
    /// the link takes any name of that root, `proc` included. On the PR's
    /// first head these failed closed; the paths entered before the root
    /// are still given.
    #[test]
    fn target_ending_in_the_container_root_leaves_no_fix_judgeable() {
        let runner = &["setup/vitest.ts"];
        for target in [
            &b"/"[..],
            b"//",
            b"/.",
            b"/..",
            b"/workspace/..",
            b"../../..",
        ] {
            leaves("p/q/l", &[("p/q/l", target)], runner);
        }
        let links = [("packages/x/cfg", &b"x/../../../.."[..])];
        let mut entered = Vec::new();
        let resolved: BTreeMap<_, _> = links.into_iter().collect();
        assert_eq!(
            resolve_base_link("packages/x/cfg", &resolved, |p| entered.push(p.to_owned())),
            Err(Unresolved::MayComeBack)
        );
        assert_eq!(entered, ["packages/x/x"]);
        leaves("packages/x/cfg", &links, runner);
    }

    /// Review run 1 of #316, finding 1: base links `a -> x`, `x/b -> ../y`
    /// and `m` into the container's root, runner path `y`. A reader of
    /// `m/proc/self/cwd/a/b` (working folder the workspace's root) reads
    /// `y`, as a reader of `m/a/b` does under `m -> /proc/self/cwd`. The
    /// review's two fixes, `a` replaced by a folder holding `a/b` and `a`
    /// retargeted to an added `evil/b`, passed `check`; now they are
    /// refused with every other diff, and both forms of `m` alike.
    #[test]
    fn link_into_the_container_root_leaves_no_fix_judgeable() {
        for target in [&b"/"[..], b"..", b"/workspace/..", b"/proc/self/cwd"] {
            let links = [("a", &b"x"[..]), ("m", target), ("x/b", b"../y")];
            let shown = String::from_utf8_lossy(target);
            leaves("m", &links, &["y"]);
            for fix in [&["a", "a/b"][..], &["a", "evil", "evil/b"]] {
                let detail = on_base(fix, &links, &["y"]).expect_err("refused");
                assert!(
                    detail
                        .starts_with("the fix: symlink 1 of the base, \"m\", leaves the workspace"),
                    "{shown}: {detail}"
                );
                assert!(detail.ends_with(NO_DIFF), "{shown}: {detail}");
            }
        }
    }

    /// ADR-088 D2's second case: a relative target the resolution does not
    /// follow and with no `..` or `workspace` left stays in the tree by its
    /// own components; one whose first component is a link into the
    /// container's root leaves through that link, which refuses every
    /// diff on its own.
    #[test]
    fn unfollowable_target_through_a_link_to_the_root_leaves_by_that_link() {
        let links = [
            ("a", &b"x"[..]),
            ("l", b"m/proc/self/cwd/a/b\xff"),
            ("m", b"/"),
            ("x/b", b"../y"),
        ];
        let resolved: BTreeMap<_, _> = links.into_iter().collect();
        assert_eq!(
            resolve_base_link("l", &resolved, |_| {}),
            Err(Unresolved::FailsClosed)
        );
        leaves("m", &links, &["y"]);
        let detail = on_base(&["a", "a/b"], &links, &["y"]).expect_err("refused");
        assert!(
            detail.starts_with("the fix: symlink 2 of the base, \"m\", leaves the workspace"),
            "{detail}"
        );
    }

    /// The issue's own example: a link at the runner path `.env` back
    /// through `/proc/self/cwd/cfg` was refused on main by the rule for a
    /// link at a runner path, and still is.
    #[test]
    fn link_back_through_proc_at_a_runner_path_is_refused() {
        let links = [(".env", &b"/proc/self/cwd/cfg"[..])];
        for paths in [&["cfg"][..], &["zz/unrelated.ts"], &[]] {
            let detail = on_base(paths, &links, &[".env"]).expect_err("refused");
            assert!(
                detail.starts_with(
                    "the fix: symlink 0 of the base is at, above or beneath the runner path \".env\""
                ),
                "{detail}"
            );
        }
    }

    /// Of two links that leave, the first in the base's order is named.
    #[test]
    fn first_link_that_leaves_is_named() {
        let links = [
            ("b/y", &b"/proc/self/cwd/c"[..]),
            ("0", b"1"),
            ("a/x", b"/usr/lib/x"),
        ];
        let detail = on_base(&[], &links, &["setup/vitest.ts"]).expect_err("refused");
        assert!(
            detail.starts_with("the fix: symlink 1 of the base, \"a/x\", leaves the workspace"),
            "{detail}"
        );
        assert!(!detail.contains("b/y"), "{detail}");
    }

    #[test]
    fn may_come_back_reads_every_component_left() {
        let rest = |parts: &[&str]| may_come_back(parts.iter().map(|p| p.as_bytes()));
        assert_eq!(rest(&[]), Unresolved::FailsClosed);
        assert_eq!(rest(&["", "lib", "x", "."]), Unresolved::FailsClosed);
        assert_eq!(
            rest(&["...", ".. ", "workspace2", "Workspace"]),
            Unresolved::FailsClosed
        );
        assert_eq!(rest(&["a", "b", ".."]), Unresolved::MayComeBack);
        assert_eq!(rest(&["a", "b", "workspace"]), Unresolved::MayComeBack);
    }

    #[test]
    fn base_link_with_non_utf8_target_fails_closed() {
        refused("a/l", &[("a/l", b"x\xff")], &["setup/vitest.ts"]);
        refused(
            "a/l",
            &[("a/l", b"../m"), ("m", b"\xff")],
            &["setup/vitest.ts"],
        );
    }

    #[test]
    fn base_link_target_over_4095_bytes_fails_closed() {
        // `./` repeated, then a name: the same path at any length.
        let target = |bytes: usize| {
            let mut t = "./".repeat((bytes - 5) / 2);
            t.push_str(if bytes.is_multiple_of(2) {
                "x.txt"
            } else {
                "other"
            });
            while t.len() < bytes {
                t.push('x');
            }
            t
        };
        let (fits, long) = (target(4095), target(4096));
        assert_eq!((fits.len(), long.len()), (4095, 4096));
        let runner = &["setup/vitest.ts"];
        assert_eq!(at("link", &[("link", fits.as_bytes())], runner), Ok(()));
        refused("link", &[("link", long.as_bytes())], runner);
        refused("l", &[("l", b"m"), ("m", long.as_bytes())], runner);
    }

    /// Every link of a chain resolves where the last one does.
    #[test]
    fn base_link_chain_is_followed() {
        let links = [
            ("a/one", &b"../b/two"[..]),
            ("b/two", b"three"),
            ("b/three", b"../.env"),
        ];
        for (link, _) in links {
            refused(link, &links, &[".env"]);
        }
        // `b` is a folder the resolution enters, so a path beneath it is
        // refused too, though only `b/two` and `b/three` are on the way.
        refused("b/four", &links, &[".env"]);
        assert_eq!(at("c/four", &links, &[".env"]), Ok(()));
    }

    /// A folder on the way that is a link: `cfg/x` is `real/x`, and a `..`
    /// after it leaves `real`, not the folder the link is in.
    #[test]
    fn base_link_through_a_linked_folder_is_followed() {
        let links = [("cfg", &b"deep/real"[..]), ("l", b"cfg/x.ts")];
        refused("l", &links, &["deep/real/x.ts"]);
        assert_eq!(at("l", &links, &["cfg2/x.ts"]), Ok(()));
        let links = [("cfg", &b"deep/real"[..]), ("l", b"cfg/../x.ts")];
        refused("l", &links, &["deep/x.ts"]);
        assert_eq!(at("l", &links, &["x.ts"]), Ok(()));
    }

    /// Review run 1 of #288 part 2: a change at a path the resolution only
    /// passes through sends the link elsewhere. Retargeting `cfg` to
    /// `evil/sub` makes `l` read `evil/x.ts`; replacing the folder `d` by a
    /// link makes `d/../.env` another file. Every path the resolution
    /// enters is protected, at, above and beneath.
    #[test]
    fn change_on_the_way_of_a_base_link_is_refused() {
        let links = [("cfg", &b"deep/real"[..]), ("l", b"cfg/../x.ts")];
        let runner = &["deep/x.ts"];
        for on_the_way in ["cfg", "deep/real", "deep/real/keep.ts"] {
            refused(on_the_way, &links, runner);
        }
        // `deep` is above the runner path itself.
        assert!(at("deep", &links, runner).is_err());
        // Off the way, and the same change when `l` leads to no runner path.
        assert_eq!(at("evil/x.ts", &links, runner), Ok(()));
        assert_eq!(at("cfg", &links, &["x.ts"]), Ok(()));
        // A real folder on the way, which the fix replaces by a link: the
        // change is at `d`, whatever the new entry is.
        let links = [("l", &b"d/../.env"[..])];
        refused("d", &links, &[".env"]);
        assert_eq!(at("e", &links, &[".env"]), Ok(()));
        // A link in a chain, not only the first.
        let links = [("a", &b"b"[..]), ("b", b"c/../.env"), ("c", b"real")];
        for on_the_way in ["a", "b", "c", "real"] {
            refused(on_the_way, &links, &[".env"]);
        }
    }

    /// The detail names the first change on the way, not the one a later
    /// path of the resolution meets.
    #[test]
    fn first_change_on_the_way_is_named() {
        let base_links = vec![
            BaseLink {
                path: String::from("cfg"),
                target: b"deep/real".to_vec(),
            },
            BaseLink {
                path: String::from("l"),
                target: b"cfg/../x.ts".to_vec(),
            },
        ];
        let patch = Patch {
            changes: vec![change("cfg"), change("deep/real/keep.ts")],
            base_links,
        };
        let runner = [RelativePath::parse("deep/x.ts").expect("fixed path")];
        let got = check("the fix", &patch, &runner).expect_err("refused");
        assert!(
            got.detail().starts_with("the fix: change 0 is at"),
            "{}",
            got.detail()
        );
    }

    /// `n` links, `l00 -> l01 -> ... -> other.txt`.
    fn chain(n: usize) -> Vec<(String, String)> {
        (0..n)
            .map(|i| {
                let target = if i + 1 == n {
                    String::from("other.txt")
                } else {
                    format!("l{:02}", i + 1)
                };
                (format!("l{i:02}"), target)
            })
            .collect()
    }

    /// Linux follows 40 links in one resolution and gives ELOOP at the
    /// 41st, the first link included.
    #[test]
    fn base_link_chain_of_40_resolves_41_fails_closed() {
        let runner = &["setup/vitest.ts"];
        for (n, resolves) in [(39, true), (40, true), (41, false)] {
            let chain = chain(n);
            let links: Vec<(&str, &[u8])> = chain
                .iter()
                .map(|(l, t)| (l.as_str(), t.as_bytes()))
                .collect();
            if resolves {
                assert_eq!(at("l00", &links, runner), Ok(()), "{n}");
            } else {
                refused("l00", &links, runner);
                // The second link is on the way of the first, which fails
                // closed; on its own its chain is 40 long.
                refused("l01", &links, runner);
                assert_eq!(at("l01", &links[1..], runner), Ok(()), "{n}");
            }
        }
    }

    #[test]
    fn base_link_loop_fails_closed() {
        let runner = &["setup/vitest.ts"];
        let links = [("a", &b"b"[..]), ("b", b"a")];
        refused("a", &links, runner);
        refused("b", &links, runner);
        refused("self", &[("self", b"self")], runner);
    }

    /// A long chain of long targets costs its bytes, not their square.
    #[test]
    fn base_link_resolution_is_bounded() {
        let deep = "d/".repeat(2_000);
        let chain: Vec<(String, String)> = (0..40)
            .map(|i| (format!("l{i:02}"), format!("l{:02}/{deep}x", i + 1)))
            .collect();
        let links: Vec<(&str, &[u8])> = chain
            .iter()
            .map(|(l, t)| (l.as_str(), t.as_bytes()))
            .collect();
        assert_eq!(at("l00", &links, &["setup/vitest.ts"]), Ok(()));
    }

    #[test]
    fn tool_config_names() {
        for yes in [
            ".swcrc",
            "packages/twenty-server/src/.swcrc",
            "packages/.swcrc",
            "a/.svgrrc",
            "a/b/.svgrrc.json",
            "a/.svgrrc.yaml",
            "a/.svgrrc.yml",
            "src/assets/icons/new/.svgrrc.js",
            "a/.svgrrc.ts",
            "a/.svgrrc.cjs",
            "a/.svgrrc.mjs",
            "a/svgr.config.js",
            "svgr.config.ts",
            "a/svgr.config.cjs",
            "a/svgr.config.mjs",
            "a/.config/svgrrc",
            ".config/svgrrc.json",
            "a/.config/svgrrc.yaml",
            "a/.config/svgrrc.yml",
            "a/.config/svgrrc.js",
            "a/.config/svgrrc.ts",
            "a/.config/svgrrc.cjs",
            "a/.config/svgrrc.mjs",
            "a/.config",
            ".config",
            "tsconfig.json",
            "packages/x/src/translations/utils/tsconfig.json",
            "a/jsconfig.json",
            "a/tsconfig.lib.json",
            "a/tsconfig.app.spec.json",
        ] {
            assert!(tool_config_name(yes).is_some(), "{yes}");
        }
        for no in [
            ".swcrc.json",
            "a/swcrc",
            "a/.SWCRC",
            "a/.swcrc/x.ts",
            "a/.svgrrc.toml",
            "a/svgrrc.js",
            "a/svgr.config.json",
            "a/.config/other.json",
            "a/config/svgrrc.js",
            "a/.config.js",
            "a/x.config",
            "a/b.ts",
            "a/tsconfig..json",
            "a/tsconfig.json5",
            "a/TSConfig.json",
            "a/tsconfig.tsbuildinfo",
            "a/my-tsconfig.json",
            "a/tsconfig.json/x.ts",
        ] {
            assert!(tool_config_name(no).is_none(), "{no}");
        }
    }

    #[test]
    fn check_config_names() {
        for yes in [
            "biome.json",
            "apps/web/biome.json",
            "a/biome.jsonc",
            "a/.biome.json",
            "a/.biome.jsonc",
            "apps/web/.gitignore",
            ".ignore",
            "packages/x/tsconfig.json",
            "tsconfig.build.json",
            "a/tsconfig.app.spec.json",
            "a/jsconfig.json",
            "a/b/eslint.config.mjs",
            "eslint.config.cts",
            "a/.eslintrc",
            "a/.eslintrc.yml",
            "a/.eslintignore",
            "a/.eslintcache",
            "apps/web/tsconfig.tsbuildinfo",
            "packages/trpc/tsconfig.server.build.tsbuildinfo",
            "dist/TSConfig.Build.tsbuildinfo",
            ".tsbuildinfo",
            "apps/web/node_modules/@types/x/index.d.ts",
            "node_modules/x",
            "a/node_modules",
            ".oxlintrc.json",
            "packages/twenty-server/.oxlintrc.json",
            "a/.oxlintrc.jsonc",
            "a/oxlint.config.ts",
            "a/oxlint.config.mts",
            ".oxfmtrc.jsonc",
            "a/b/.oxfmtrc.json",
            "a/oxfmt.config.ts",
            "a/oxfmt.config.mts",
            "packages/twenty-server/.prettierignore",
            "a/.editorconfig",
        ] {
            assert!(check_config_name(yes).is_some(), "{yes}");
        }
        for no in [
            "biome.ts",
            "Biome.json",
            "apps/biome.json/x.ts",
            "tsconfig..json.ts",
            "tsconfig.json.bak",
            "my-tsconfig.json",
            "tsconfig..json",
            "a/eslint.config.json",
            "a/.eslintrc.mjs",
            "a/.gitignored",
            "node_modules.ts",
            "a/node_modules2/x",
            "a/x.TSBUILDINFO",
            "a/x.tsbuildinfo.bak",
            "a/x.tsbuildinfo/y.ts",
            "a/.eslintcache.json",
            "a/b.ts",
            "a/.oxlintrc.i18n.json",
            "a/x.oxlintrc.json",
            "a/.oxlintrc.json.bak",
            "a/.OXLINTRC.json",
            "a/oxlint.config.js",
            "a/vite.config.ts",
            "a/.oxlintignore",
            "a/.prettierrc",
            "a/.editorconfig/x.ts",
        ] {
            assert!(check_config_name(no).is_none(), "{no}");
        }
    }

    /// One side of a change.
    fn side(kind: EntryKind, data: &[u8]) -> Option<Entry> {
        Some(Entry {
            kind,
            data: data.to_vec(),
        })
    }

    fn file() -> Option<Entry> {
        side(EntryKind::File, b"x\n")
    }

    fn link(target: &str) -> Option<Entry> {
        side(EntryKind::Symlink, target.as_bytes())
    }

    /// A patch of these changes, `(path, before, after)`, on a base that
    /// holds `links`, all in path order.
    fn patch_of(changes: &[(&str, Option<Entry>, Option<Entry>)], links: &[(&str, &str)]) -> Patch {
        let mut patch = Patch {
            changes: changes
                .iter()
                .map(|(path, before, after)| Change {
                    path: String::from(*path),
                    before: before.clone(),
                    after: after.clone(),
                })
                .collect(),
            base_links: links
                .iter()
                .map(|(path, target)| BaseLink {
                    path: String::from(*path),
                    target: target.as_bytes().to_vec(),
                })
                .collect(),
        };
        patch.changes.sort_by(|a, b| a.path.cmp(&b.path));
        patch.base_links.sort_by(|a, b| a.path.cmp(&b.path));
        patch
    }

    /// What `check_link_structure` says of `patch` with the runner path
    /// `runner`.
    fn structure(patch: &Patch, runner: &str) -> Result<(), String> {
        let runner = [RelativePath::parse(runner).expect("fixed path")];
        check_link_structure("the fix", patch, &runner).map_err(|f| String::from(f.detail()))
    }

    /// `check` alone passes `patch`, the gap on main before ADR-121, and
    /// `check_link_structure` refuses it by `rule` at the change of
    /// `path`, with a detail that repeats no path and no target of the
    /// patch.
    fn only_structure_refuses(patch: &Patch, runner: &str, path: &str, rule: &str) {
        let list = [RelativePath::parse(runner).expect("fixed path")];
        assert_eq!(check("the fix", patch, &list), Ok(()), "{path}");
        let detail = structure(patch, runner).expect_err(path);
        let index = patch
            .changes
            .iter()
            .position(|c| c.path == path)
            .expect("a change");
        assert!(
            detail.starts_with(&format!("the fix: change {index} ")),
            "{path}: {detail}"
        );
        assert!(detail.ends_with(&format!("(ADR-121, {rule})")), "{detail}");
        for change in &patch.changes {
            assert!(
                !change.path.contains(['/', '.', '-']) || !detail.contains(&change.path),
                "{detail}"
            );
        }
    }

    /// K1: a base link retargeted, removed, or replaced by a file, an
    /// executable, a gitlink or a folder; also each of the links Cal.diy
    /// has at its pin that lead to no runner path.
    #[test]
    fn fix_at_a_base_link_is_refused() {
        let at = "docs/cfg";
        let links = [(at, "../config")];
        let was = || link("../config");
        for after in [
            link("../evil"),
            None,
            file(),
            side(EntryKind::Executable, b"x"),
            side(EntryKind::Gitlink, BASE_COMMIT.as_bytes()),
        ] {
            let patch = patch_of(
                &[
                    ("aa.ts", file(), None),
                    (at, was(), after),
                    ("zz.ts", None, file()),
                ],
                &links,
            );
            only_structure_refuses(&patch, "runner/entry.js", at, "K1");
        }
        let folder = patch_of(
            &[(at, was(), None), ("docs/cfg/a.ts", None, file())],
            &links,
        );
        only_structure_refuses(&folder, "runner/entry.js", at, "K1");
        // Either side of the patch alone shows it.
        let unlisted = patch_of(&[(at, was(), link("x"))], &[]);
        only_structure_refuses(&unlisted, "runner/entry.js", at, "K1");
        let listed = patch_of(&[(at, file(), file())], &links);
        only_structure_refuses(&listed, "runner/entry.js", at, "K1");
        for (path, target) in [
            (".claude/rules", "../agents/rules"),
            (".claude/skills", "../agents/skills"),
            (".cursor/rules", "../agents/rules"),
            (".cursor/skills", "../agents/skills"),
            ("CLAUDE.md", "AGENTS.md"),
            ("specs/_templates/CLAUDE.md", "AGENTS.md"),
        ] {
            let patch = patch_of(
                &[(path, link(target), link("elsewhere"))],
                &[(path, target)],
            );
            only_structure_refuses(&patch, "vitest.config.mts", path, "K1");
        }
    }

    const BASE_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// K2: a folder of the base becomes a file, a link or a gitlink, also
    /// where a changed sibling `a-b` sorts between `a` and `a/x`, and where
    /// only a path deeper in the folder was there.
    #[test]
    fn fix_replacing_a_base_folder_is_refused() {
        for after in [
            file(),
            link("evil"),
            side(EntryKind::Gitlink, BASE_COMMIT.as_bytes()),
        ] {
            for beneath in ["a/x", "a/deep/er/x"] {
                let patch = patch_of(
                    &[
                        ("a", None, after.clone()),
                        ("a-b", file(), file()),
                        (beneath, file(), None),
                    ],
                    &[],
                );
                only_structure_refuses(&patch, "runner/entry.js", "a", "K2");
            }
        }
        // Beneath another folder, with changes on both sides of it.
        let patch = patch_of(
            &[
                ("p/a", file(), None),
                ("p/stage", None, link("../evil")),
                ("p/stage.ts", file(), None),
                ("p/stage/x", file(), None),
                ("p/stage0", file(), None),
            ],
            &[],
        );
        only_structure_refuses(&patch, "runner/entry.js", "p/stage", "K2");
    }

    /// What no lookup of the base went through may change: a link or a
    /// file at a new name, a file that becomes a link or a folder, a
    /// folder whose files go or move, a sibling with the folder's name as
    /// a prefix.
    #[test]
    fn new_link_and_file_to_link_pass() {
        for changes in [
            vec![],
            vec![("new", None, link("lib"))],
            vec![("lib/a.ts", file(), link("b.ts"))],
            vec![("a", file(), None), ("a/x", None, file())],
            vec![("a/x", file(), None), ("a/y", file(), None)],
            vec![("a/x", file(), None), ("b/x", None, file())],
            vec![
                ("a", None, link("b")),
                ("a-b", file(), None),
                ("ab/x", file(), None),
            ],
            vec![("a", None, None), ("a/x", file(), None)],
            // Both sides beneath: `a` itself is no entry before.
            vec![("a", None, file()), ("a/x", None, file())],
        ] {
            let patch = patch_of(&changes, &[("other", "lib")]);
            assert_eq!(structure(&patch, "runner/entry.js"), Ok(()), "{changes:?}");
        }
    }

    #[test]
    fn no_runner_path_refuses_nothing() {
        for patch in [
            patch_of(&[], &[]),
            patch_of(&[("l", link("a"), link("b"))], &[("l", "a")]),
            patch_of(&[("a", None, link("b")), ("a/x", file(), None)], &[]),
        ] {
            assert_eq!(check_link_structure("the fix", &patch, &[]), Ok(()));
        }
    }

    /// The first example of #321: a base link leads through a sealed
    /// folder, where a link leads back to one the fix retargets, or into a
    /// folder it is left again from with `..`.
    #[test]
    fn sealed_link_examples_are_refused() {
        // node_modules/fixture-cfg -> ../shared, shared -> real.
        let patch = patch_of(
            &[
                ("evil/entry.js", None, file()),
                ("shared", link("real"), link("evil")),
            ],
            &[
                ("shared", "real"),
                ("tools/s", "../node_modules/fixture-cfg/entry.js"),
            ],
        );
        only_structure_refuses(&patch, "runner/entry.js", "shared", "K1");
        // node_modules/fixture-stage -> ../stage/sub.
        let patch = patch_of(
            &[
                ("evil/entry.js", None, file()),
                ("evil/sub/keep", None, file()),
                ("stage/sub", None, link("../evil/sub")),
                ("stage/sub/keep", file(), None),
            ],
            &[("tools/s", "../node_modules/fixture-stage/../entry.js")],
        );
        only_structure_refuses(&patch, "stage/entry.js", "stage/sub", "K2");
    }

    /// The examples #321 was widened by: the open adds `m -> /` or
    /// `gen -> a`, and a base link reads through it.
    #[test]
    fn open_added_link_examples_are_refused() {
        let root = [
            ("a", "x"),
            ("p/q/l", "../../m/proc/self/cwd/a/b"),
            ("x/b", "../y"),
        ];
        let patch = patch_of(&[("a", link("x"), link("evil"))], &root);
        only_structure_refuses(&patch, "y", "a", "K1");
        let gen_link = [("a", "x"), ("cfg", "gen/b"), ("x/b", "../y")];
        let patch = patch_of(&[("a", link("x"), link("evil"))], &gen_link);
        only_structure_refuses(&patch, "y", "a", "K1");
    }

    /// #325: a base link leads to a folder that holds another one into a
    /// runner path, and the fix retargets the first; then three links in a
    /// row, each of them changed in turn.
    #[test]
    fn folder_before_a_protected_link_is_refused() {
        let two = [("a", "x"), ("x/b", "../y")];
        for after in [link("evil"), file(), None] {
            let patch = patch_of(&[("a", link("x"), after)], &two);
            only_structure_refuses(&patch, "y", "a", "K1");
        }
        let chain = [
            ("first", "second"),
            ("second", "third"),
            ("third/b", "../y"),
        ];
        for (at, was) in [("first", "second"), ("second", "third")] {
            let patch = patch_of(&[(at, link(was), link("evil"))], &chain);
            only_structure_refuses(&patch, "y", at, "K1");
        }
    }
}
