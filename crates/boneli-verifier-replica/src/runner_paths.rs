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
//! Every refusal is a [`JobFailure`] before any pod exists. It names the
//! rule, the change's index and the operator's runner path, never the
//! agent's path or bytes.

use boneli_app::{JobFailure, RelativePath};
use boneli_domain::Patch;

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
fn typescript_config_name(last: &str) -> bool {
    last == "tsconfig.json"
        || last == "jsconfig.json"
        || last
            .strip_prefix("tsconfig.")
            .and_then(|rest| rest.strip_suffix(".json"))
            .is_some_and(|middle| !middle.is_empty())
}

/// Why `path` is a name a transform or build tool reads its
/// configuration from, if it is. Exact, as Linux compares names.
fn tool_config_name(path: &str) -> Option<&'static str> {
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
///   file `.eslintcache`.
///
/// Every `tsconfig.<name>.json` and every name ending in `.tsbuildinfo` is
/// refused besides (see [`check_config_name`]): a configuration extends or
/// references the former by path, which the operator lists only when the
/// base holds them, and `tsc` with `incremental` or `composite` takes
/// type information for files whose hashes match from the latter, named
/// after the configuration or `outFile`, so a forged one turns a type
/// error into exit 0.
pub(crate) const CHECK_CONFIG_NAMES: [&str; 22] = [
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
];

/// Why `path` is a name the code checks read their configuration from,
/// if it is: a name of [`CHECK_CONFIG_NAMES`], a `tsconfig.<name>.json`, a
/// name ending in `.tsbuildinfo`, or a path through a `node_modules` folder,
/// whose packages and `@types` the type checker and the linters resolve
/// before the sealed dependencies. Exact, as Linux compares names.
fn check_config_name(path: &str) -> Option<&'static str> {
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
fn related(path: &str, runner: &str) -> bool {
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
fn macro_component(component: &str) -> bool {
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
fn macro_name(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or(path);
    if MACRO_CONFIG_NAMES.contains(&last) {
        return Some("a babel-plugin-macros configuration name");
    }
    if path.split('/').any(macro_component) {
        return Some("a module name babel-plugin-macros loads as a macro");
    }
    None
}

/// Checks every change and every base link of `patch` (the diff called
/// `diff` in the detail) against the runner paths, the macro names and the
/// transform and build tool configuration names.
pub(crate) fn check(diff: &str, patch: &Patch, runner: &[RelativePath]) -> Result<(), JobFailure> {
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

#[cfg(test)]
mod tests {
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
        ] {
            assert!(check_config_name(no).is_none(), "{no}");
        }
    }
}
