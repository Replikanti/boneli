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
/// `diff` in the detail) against the runner paths and the macro names.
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
}
