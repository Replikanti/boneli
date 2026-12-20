//! The base's TypeScript configuration as the per-fix probe reads it
//! (#347, ADR-101 D1): every tracked file whose name the code checks
//! refuse a fix to change (`tsconfig.json`, `jsconfig.json`,
//! `tsconfig.<name>.json`), outside any `node_modules` folder, with the
//! closure of its `extends` and `references`, each read once from the base
//! and parsed as `tsc` reads it: comments and trailing commas allowed.
//!
//! From each such file and the files it extends the probe takes `baseUrl`
//! and `paths` into one [`ModuleConfig`], the union over the whole tree: a
//! file of one package can be compiled by another package's program under
//! that program's `paths` (Cal.diy's `apps/web` compiles files of
//! `packages/features` under its `~/*`), so the configuration nearest a
//! file is not the one that resolves it. What it does not model is a
//! [`ConfigGap`]: `rootDirs` with two or more folders, `moduleSuffixes`
//! with an entry other than `""`, a file it cannot read, an `extends` it
//! cannot resolve to a tracked file as `tsc` does or through steps it
//! models exactly, a bare package name a manifest at or above declares
//! with a registry range and nothing links to the tree (an external base,
//! the only `extends` that may name no tracked file, review run 3 of PR
//! #367), a closure file the fix changes, a file the fix adds or changes at an `extends` candidate
//! `tsc` looks at, an `extends` candidate beneath a link. A package-name
//! `extends` also needs the install's record to agree (#382, ADR-107):
//! every counted lockfile entry for the name a registry copy (an external
//! base) or a workspace link to a holder's folder (a held name), and no
//! install setting the probe does not model, else the configuration is
//! unreadable ([`Closure::installs`], `lockfile.rs`). Each is
//! tree-wide but one: an external base under a configuration that a file
//! the probe read gives its `include` or `files` (`tsc`'s merge, array
//! order included), with values it can bound, is scoped to what that
//! configuration compiles, its folder and those values' roots (#347 STOP
//! 2, [`ModuleConfig::gap_scopes`]).

use std::collections::BTreeMap;

use boneli_app::check_probe::{
    ConfigGap, MAX_LOCKFILE_BYTES, MAX_PLACE_BYTES, Manifest, ModuleConfig, lockfile_charge,
};
use boneli_app::{RelativePath, TreeFiles};
use boneli_domain::{Change, UnknownCause};
use boneli_json::{Limits, MAX_DEPTH, Value, parse};

use crate::lockfile::{
    BUN_LOCKFILES, LOCKFILE_NAMES, Lockfile, Refused, Resolution, UNREAD_LOCKFILES, Yarnrc,
    lockfile, npmrc_names_a_pnpmfile, workspace_member, yarnrc,
};
use crate::runner_paths::typescript_config_name;

/// `bytes` as JSON: the `//` and `/* */` comments outside strings, each
/// replaced by one blank, and every `,` before a `}` or a `]` (blanks
/// between) removed, as `tsc` reads a configuration file. A line comment
/// ends at a line feed, a carriage return, U+2028 or U+2029, as in
/// JavaScript. A string is read with its `\` escapes, so `"~/*"` and
/// `"a//b"` stay. `None` for an unclosed string or block comment.
pub(crate) fn strip_jsonc(bytes: &[u8]) -> Option<Vec<u8>> {
    let line_end = |at: usize| {
        matches!(bytes[at], b'\n' | b'\r')
            || (bytes[at..].starts_with("\u{2028}".as_bytes())
                || bytes[at..].starts_with("\u{2029}".as_bytes()))
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                loop {
                    match bytes.get(i)? {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                out.extend_from_slice(&bytes[start..i]);
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && !line_end(i) {
                    i += 1;
                }
                out.push(b' ');
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let rest = &bytes[i + 2..];
                let end = rest.windows(2).position(|w| w == b"*/")?;
                i += 2 + end + 2;
                out.push(b' ');
            }
            b @ (b'}' | b']') => {
                let mut k = out.len();
                while k > 0 && matches!(out[k - 1], b' ' | b'\t' | b'\n' | b'\r') {
                    k -= 1;
                }
                if k > 0 && out[k - 1] == b',' {
                    out.remove(k - 1);
                }
                out.push(b);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The JSON object of a configuration file's bytes, after a byte order
/// mark (which `tsc` skips) and [`strip_jsonc`]; `None` over
/// [`MAX_PLACE_BYTES`], the size bound of every file the probe reads, or
/// when no JSON object is left.
fn config_object(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_PLACE_BYTES {
        return None;
    }
    let bytes = bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes);
    let json = strip_jsonc(bytes)?;
    let limits = Limits::new(MAX_PLACE_BYTES, MAX_DEPTH, MAX_PLACE_BYTES).ok()?;
    parse(&json, &limits)
        .ok()
        .filter(|root| root.as_object().is_some())
}

/// One configuration file as read: its path, the tracked files its
/// `extends` resolves to, all of them and each entry's in the array's
/// order (none for an entry that names no tracked file: an external
/// base), whether one is external, the configurations its `references`
/// name, its `include` and `files` values, whether it sets each, and its
/// `baseUrl` and `paths` as written.
#[derive(Clone, Debug, Default)]
struct ConfigFile {
    folder: String,
    extends: Vec<String>,
    entries: Vec<Vec<String>>,
    external: bool,
    references: Vec<String>,
    compiles: Vec<String>,
    sets_include: bool,
    sets_files: bool,
    base_url: Option<String>,
    paths: Vec<(String, Vec<String>)>,
}

/// Who gives a configuration its `include` or its `files` (review run 1
/// of PR #367, finding 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Setter {
    /// A file the probe read.
    Tracked,
    /// Nobody: `tsc`'s default.
    Unset,
    /// Maybe an external base.
    Unknown,
}

/// Who gives the configuration at `path` its `include` (`files` when
/// `include` is false), as `tsc` 5.9.3 merges them
/// (`applyExtendedConfig`): the file's own value when it sets one (an
/// empty list included), else that of the last `extends` entry that gives
/// one, each entry by the same rule; an external entry may give one, so
/// it is `Unknown`, and so is an entry whose candidates (several tracked
/// files a package name may resolve to) do not agree.
fn setter(files: &BTreeMap<String, ConfigFile>, path: &str, include: bool) -> Setter {
    let Some(file) = files.get(path) else {
        return Setter::Unknown;
    };
    if (include && file.sets_include) || (!include && file.sets_files) {
        return Setter::Tracked;
    }
    for entry in file.entries.iter().rev() {
        let mut each = entry.iter().map(|p| setter(files, p, include));
        let first = each.next().unwrap_or(Setter::Unknown);
        let agreed = if each.all(|s| s == first) {
            first
        } else {
            Setter::Unknown
        };
        if agreed != Setter::Unset {
            return agreed;
        }
    }
    Setter::Unset
}

/// What reading one path of the closure gave.
enum Loaded {
    File(ConfigFile),
    Gap(ConfigGap),
    Over,
}

/// A package-name `extends` whose source the install's record must
/// confirm (#382, ADR-107 D3): its name, and the folders of the workspace
/// manifests that hold it (none for an external base).
struct Package {
    name: String,
    holders: Vec<String>,
}

/// The file names of the install settings the probe reads or refuses at
/// or above a configuration (#382, ADR-107 D4), beside the lockfiles.
const SETTINGS_NAMES: [&str; 3] = [".yarnrc.yml", ".npmrc", "bunfig.toml"];

/// One file of the install's record as read, once per probe (#382,
/// ADR-107 D6).
enum Recorded {
    Lockfile(Result<Lockfile, Refused>),
    Yarnrc(Result<Yarnrc, Refused>),
    /// An `.npmrc`: whether it names a pnpm hook file.
    Npmrc(bool),
    /// Missing, over its size bound, or a name the probe does not read.
    Unreadable,
}

/// The files of the install's record read so far, by path.
type Records = BTreeMap<String, Recorded>;

/// The last component of `path`.
fn last_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether the folder `folder` is `dir` or a folder above it.
fn at_or_above(folder: &str, dir: &str) -> bool {
    folder.is_empty() || dir == folder || dir.starts_with(&format!("{folder}/"))
}

/// The folder a workspace path of a lockfile in `lock_dir` names (#382,
/// ADR-107 D3): `.` that folder, else the path joined to it; `None` for an
/// empty or absolute path, one with a `\`, an empty component (a doubled or
/// a trailing `/`) or a climb above the root.
fn workspace_folder(lock_dir: &str, path: &str) -> Option<String> {
    if path == "." {
        return Some(String::from(lock_dir));
    }
    if path.is_empty() || path.contains('\\') || path.split('/').any(str::is_empty) {
        return None;
    }
    joined(lock_dir, path)
}

/// The folder of `path`, empty at the root.
fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// `path` from the folder `dir`, normalised; `None` when it climbs above
/// the root.
fn joined(dir: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|c| !c.is_empty()).collect();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    Some(parts.join("/"))
}

/// Whether `value` names nothing of the tree: absolute, or with a scheme
/// or a drive (a `:` before the first `/`).
fn outside(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with('\\')
        || value
            .split('/')
            .next()
            .is_some_and(|first| first.contains(':'))
}

/// `value`, a `baseUrl` or a `paths` target written in a file of the
/// folder `dir`, as a path from the root, not normalised: `${configDir}`
/// is the folder of the configuration `tsc` runs (`leaf`), anything else
/// is taken from `dir`. `None` for a value that names nothing of the tree.
fn from_root(value: &str, dir: &str, leaf: &str) -> Option<String> {
    if let Some(rest) = value.strip_prefix("${configDir}") {
        return Some(format!("{leaf}/{rest}"));
    }
    if outside(value) {
        return None;
    }
    Some(if dir.is_empty() {
        String::from(value)
    } else {
        format!("{dir}/{value}")
    })
}

/// The folder or file, from the root, at or beneath which an `include` or
/// `files` value written in a file of the folder `dir` matches anything
/// (#347 STOP 2): its components before the first that holds a wildcard
/// (`*` or `?`), normalised; `${configDir}` is the folder `leaf` of the
/// configuration `tsc` runs. `None` for a value the probe cannot bound:
/// absolute, with a scheme or a drive, with a `\` (which `tsc` reads as
/// `/`), climbing above the root, or with a `..` after a wildcard.
fn scope_root(value: &str, dir: &str, leaf: &str) -> Option<String> {
    if value.contains('\\') {
        return None;
    }
    let at = from_root(value, dir, leaf)?;
    let mut prefix: Vec<&str> = Vec::new();
    let mut wild = false;
    for component in at.split('/') {
        if wild {
            if component == ".." {
                return None;
            }
        } else if component.contains(['*', '?']) {
            wild = true;
        } else {
            prefix.push(component);
        }
    }
    joined("", &prefix.join("/"))
}

/// The package name and the subpath of a bare `extends` (after
/// `normalizeSlashes`), as `tsc`'s `parsePackageName` splits it: the
/// first component, or the first two when it starts with `@`. `None` for
/// any other form: starting with `.`, starting with `#` (a subpath import
/// `tsc` resolves through the `imports` of the nearest manifest, review
/// run 3 of PR #367, finding 1), with a `:` in the first component
/// (a drive or a scheme), with an empty component (an empty name, an
/// absolute path, a doubled or a trailing `/`), or a `.` or `..` one
/// (which `tsc` would normalise into another path).
fn package_name(spec: &str) -> Option<(&str, &str)> {
    if spec.starts_with('.') || spec.starts_with('#') {
        return None;
    }
    let components: Vec<&str> = spec.split('/').collect();
    if components[0].contains(':')
        || components
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return None;
    }
    let count = if spec.starts_with('@') { 2 } else { 1 }.min(components.len());
    let length = components[..count].iter().map(|c| c.len()).sum::<usize>() + count - 1;
    Some((&spec[..length], spec[length..].trim_start_matches('/')))
}

/// Whether `tsc` 5.9.3's configuration lookup of the path `path` in a
/// package is one the probe models exactly (review run 3 of PR #367,
/// findings 4 and 5): its last component ends in `.json`, or has no `.`.
/// Any other extension `tsc` replaces or strips before it tries `.json`
/// (`loadModuleFromFileNoImplicitExtensions`: `.js` and `.ts` by their
/// own, `.d.ts` whole, an unknown one by its last `.`), so the probe
/// refuses it rather than follow each rule.
fn modelled(path: &str) -> bool {
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    name.ends_with(".json") || !name.contains('.')
}

/// The files, from the root, `tsc` 5.9.3 may read in a configuration
/// lookup of the [`modelled`] path `at` in a package
/// (`loadModuleFromFile`, then `loadNodeModuleFromDirectoryWorker`),
/// pushed to `candidates`: `at` when it ends in `.json`, `at.json` and
/// `at/tsconfig.json`; and `at/package.json`, whose `tsconfig` field
/// `tsc` would follow, pushed to `nested`. A superset: the union counts
/// every one.
fn file_candidates(at: &str, candidates: &mut Vec<String>, nested: &mut Vec<String>) {
    if at.ends_with(".json") {
        candidates.push(String::from(at));
    }
    candidates.push(format!("{at}.json"));
    candidates.push(format!("{at}/tsconfig.json"));
    nested.push(format!("{at}/package.json"));
}

/// Whether the override key `key` (a [`Manifest::overrides`] entry) may
/// name the package `name`: empty (a table that is no object), or `name`
/// in it with no character of a package name (an ASCII letter or digit,
/// `-`, `.`, `_`, `~`) right before or after it, so `**/b`, `a>b@1` and
/// `b@1.0.0` name `b`, and `b-x` does not. A superset: a parent's name in
/// a path counts too.
fn key_names(key: &str, name: &str) -> bool {
    let part = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || "-._~".contains(c));
    key.is_empty()
        || key.match_indices(name).any(|(at, _)| {
            !part(key[..at].chars().next_back()) && !part(key[at + name.len()..].chars().next())
        })
}

/// The targets, in the package, `exports` (a [`Manifest::exports`]) gives
/// the subpath (`.` or `./<rest>`) in a configuration lookup, as `tsc`
/// 5.9.3's `loadModuleFromExports` resolves it: the key equal to it when
/// one is (with no `*` and no `/` end), else every key with a `*` it
/// matches (its `*` in the target replaced by what the `*` matched) and
/// every key ending in `/` it starts with (the rest appended to a target
/// that ends in `/`); `tsc` takes the most specific of these, the probe
/// all of them. `None` for a shape the probe does not model: a key with
/// two `*`, a `*` key whose head and tail overlap in the subpath, or a
/// target that does not start with `./`, holds a `.`, `..` or
/// `node_modules` component after that, or does not end in `.json`
/// (review run 3 of PR #367, finding 4: `tsc` reads `<stem>.json` for a
/// `.js`, `.ts` or `.d.ts` target, and may take it ahead of a later
/// alternative).
fn export_targets(exports: &[(String, String)], subpath: &str) -> Option<Vec<String>> {
    let plain = |k: &str| !k.contains('*') && !k.ends_with('/');
    let exact: Vec<&str> = exports
        .iter()
        .filter(|(k, _)| plain(k) && k == subpath)
        .map(|(_, t)| t.as_str())
        .collect();
    let mut targets: Vec<String> = Vec::new();
    if !exact.is_empty() {
        targets.extend(exact.iter().map(|t| String::from(*t)));
    } else if subpath != "." {
        for (key, target) in exports {
            if key.matches('*').count() > 1 {
                return None;
            }
            if let Some((head, tail)) = key.split_once('*') {
                if !(subpath.starts_with(head) && subpath.ends_with(tail)) {
                    continue;
                }
                if subpath.len() < head.len() + tail.len() {
                    return None;
                }
                let star = &subpath[head.len()..subpath.len() - tail.len()];
                targets.push(target.replace('*', star));
            } else if key.ends_with('/')
                && subpath.starts_with(key.as_str())
                && target.ends_with('/')
            {
                targets.push(format!("{target}{}", &subpath[key.len()..]));
            }
        }
    }
    let clean = |t: &String| {
        t.strip_prefix("./").is_some_and(|after| {
            after
                .split('/')
                .all(|c| !matches!(c, "" | "." | ".." | "node_modules"))
        }) && t.ends_with(".json")
    };
    targets.iter().all(clean).then_some(targets)
}

/// The base's tree, the fix's changes and the manifests the closure's
/// paths and package names resolve over.
struct Closure<'a> {
    tree: &'a TreeFiles,
    changes: &'a [Change],
    manifests: &'a [Manifest],
}

impl Closure<'_> {
    fn tracked(&self, path: &str) -> bool {
        self.tree.files.iter().any(|f| f.as_str() == path)
    }

    fn other(&self, path: &str) -> bool {
        self.tree
            .others
            .iter()
            .any(|o| o.as_bytes() == path.as_bytes())
    }

    /// The folders above `path`, nearest last.
    fn ancestors(path: &str) -> impl Iterator<Item = &str> {
        path.match_indices('/').map(move |(at, _)| &path[..at])
    }

    /// Whether the fix changes `path` or a folder above it (a link it
    /// adds there leads `tsc` elsewhere), an addition included.
    fn changed(&self, path: &str) -> bool {
        self.changes
            .iter()
            .any(|c| c.path == path || Closure::ancestors(path).any(|a| c.path == a))
    }

    /// [`ConfigGap::Unreadable`] when a folder above one of `candidates`
    /// is a link, a gitlink or an uncitable path of the base (review run
    /// 1 of PR #367, finding 2): `tsc` follows the link to a file the
    /// probe does not read, which may be one the fix edits;
    /// [`ConfigGap::ChangedByFix`] when the fix changes one of `taken`,
    /// the candidates `tsc` looks at up to and including the one it takes
    /// (finding 1), or a folder above one.
    fn checked(&self, candidates: &[String], taken: &[String]) -> Result<(), ConfigGap> {
        let linked = candidates
            .iter()
            .any(|c| Closure::ancestors(c).any(|a| self.other(a)));
        if linked {
            return Err(ConfigGap::Unreadable);
        }
        if taken.iter().any(|c| self.changed(c)) {
            return Err(ConfigGap::ChangedByFix);
        }
        Ok(())
    }

    /// The tracked files `spec`, an `extends` of a file in `dir`, may name,
    /// as `tsc` 5.9.3 resolves it (`getExtendsConfigPath`), after it puts
    /// every `\\` through `normalizeSlashes` (review run 2 of PR #367,
    /// finding 1): a path starting with `./` or `../` as written, then with
    /// `.json` appended when it has no such end; a package name through the
    /// workspace manifests of that name ([`Closure::package`]). None only
    /// for an external base (review run 3 of PR #367, the positive rule): a
    /// bare package name ([`package_name`]) that no tracked manifest holds
    /// and that a tracked manifest in `dir` or a folder above it declares
    /// with a registry range ([`Manifest::registry`]), so an install takes
    /// it from the registry and no fix can change what `tsc` reads. Every
    /// other form is [`ConfigGap::Unreadable`]: an absolute path (the
    /// checkout is `/workspace` in a pod), a drive or a scheme, `.`, `..`
    /// (a relative module to `tsc`), `#` (a subpath import), an empty name,
    /// a relative path that names no tracked file, a name a manifest holds
    /// that gives no tracked file (review run 2, the broader rule), a name
    /// declared nowhere at or above `dir`; and any package name while a
    /// tracked manifest is unreadable, a tracked `node_modules` folder
    /// above `dir` holds it, a manifest declares it in a form that may link
    /// a folder ([`Manifest::aliased`], or `workspace:` with no manifest
    /// holding it) or an override key names it ([`key_names`]), or the tree
    /// holds a pnpm workspace file or hook ([`Closure::pnpm_files`]); and a
    /// name a manifest holds while a manifest declares it with a plain
    /// range or the tree holds a `package.json` as a link, a gitlink or an
    /// uncitable path (ADR-107 D3). The
    /// gaps of [`Closure::checked`]: a candidate beneath a link, or one the
    /// fix changes, of a relative path up to the one taken, of a package
    /// name any. For a package name it also gives the name and its
    /// holders' folders (none for an external base), whose install record
    /// the caller checks ([`Closure::installs`], #382).
    fn extends(&self, dir: &str, spec: &str) -> Result<(Vec<String>, Option<Package>), ConfigGap> {
        let spec = spec.replace('\\', "/");
        if spec.starts_with("./") || spec.starts_with("../") {
            let path = joined(dir, &spec).ok_or(ConfigGap::Unreadable)?;
            let mut candidates = vec![path.clone()];
            if !path.ends_with(".json") {
                candidates.push(format!("{path}.json"));
            }
            // As `tsc`: the path as written when it is a file, else with
            // `.json`; with neither, it looked at both.
            let at = candidates
                .iter()
                .position(|c| self.tracked(c) || self.other(c));
            let looked = at.map_or(candidates.len(), |k| k + 1);
            self.checked(&candidates, &candidates[..looked])?;
            let at = at.ok_or(ConfigGap::Unreadable)?;
            return Ok((vec![candidates[at].clone()], None));
        }
        let (name, rest) = package_name(&spec).ok_or(ConfigGap::Unreadable)?;
        let redirected = |m: &Manifest| {
            m.aliased.iter().any(|a| a == name) || m.overrides.iter().any(|k| key_names(k, name))
        };
        if self.manifests.iter().any(|m| !m.readable || redirected(m))
            || self.node_modules_holds(dir, name)
            || self.pnpm_files()
        {
            return Err(ConfigGap::Unreadable);
        }
        let holders: Vec<&Manifest> = self
            .manifests
            .iter()
            .filter(|m| m.name.as_deref() == Some(name))
            .collect();
        if holders.is_empty() {
            let at_or_above =
                |f: &str| f.is_empty() || dir == f || dir.starts_with(&format!("{f}/"));
            let registry = self
                .manifests
                .iter()
                .any(|m| at_or_above(&m.folder) && m.registry.iter().any(|r| r == name));
            let linked = self
                .manifests
                .iter()
                .any(|m| m.workspace.iter().any(|w| w == name));
            let external = Package {
                name: String::from(name),
                holders: Vec::new(),
            };
            return if registry && !linked {
                Ok((Vec::new(), Some(external)))
            } else {
                Err(ConfigGap::Unreadable)
            };
        }
        let package = Package {
            name: String::from(name),
            holders: holders.iter().map(|m| m.folder.clone()).collect(),
        };
        let mut candidates = Vec::new();
        let mut nested = Vec::new();
        for m in holders {
            Closure::package(m, rest, &mut candidates, &mut nested)?;
        }
        // A union: every candidate counts as looked at, and so does a
        // `package.json` whose `tsconfig` field `tsc` would read.
        let looked: Vec<String> = candidates.iter().chain(&nested).cloned().collect();
        self.checked(&looked, &looked)?;
        if nested.iter().any(|n| self.tracked(n) || self.other(n)) {
            return Err(ConfigGap::Unreadable);
        }
        let mut out: Vec<String> = Vec::new();
        for c in candidates {
            if (self.tracked(&c) || self.other(&c)) && !out.contains(&c) {
                out.push(c);
            }
        }
        // A held name declared with a plain range anywhere: an install
        // that does not follow the lockfile resolves that range itself,
        // and whether it links the workspace package depends on the
        // manager and its settings (review run 1 of PR #387, finding 3,
        // ADR-107 D3). `workspace:` links it by name or fails. A
        // `package.json` the tree holds as a link, a gitlink or an
        // uncitable path is a manifest the probe did not read, so it may
        // declare one (review run 2 of PR #387).
        let plain = self
            .manifests
            .iter()
            .any(|m| m.registry.iter().any(|r| r == name));
        let unread = self
            .tree
            .others
            .iter()
            .any(|o| last_of(&String::from_utf8_lossy(o.as_bytes())) == "package.json");
        if out.is_empty() || plain || unread {
            return Err(ConfigGap::Unreadable);
        }
        Ok((out, Some(package)))
    }

    /// Whether the install's record confirms where the package-name
    /// `extends` of a file in `dir` comes from (#382, ADR-107): `None`
    /// when it does, else the [`Loaded`] that ends the reading, a gap or
    /// `Over`. The lockfiles counted are every tracked one in `dir` or a
    /// folder above it, outside `node_modules` (`tsc` looks for
    /// `node_modules/<name>` there and nowhere else), but a bun lockfile in
    /// a workspace member's folder, which bun never reads
    /// ([`workspace_member`], decision 2 of #382). Every entry for the name
    /// in them must be what the manifests say, and one at least must be
    /// there: for an external base a registry copy, for a name workspace
    /// manifests hold a workspace link to a holder's folder (the second
    /// part of #382). [`ConfigGap::ChangedByFix`] when the fix adds,
    /// changes or removes a lockfile or a settings file in `dir` or above;
    /// [`ConfigGap::Unreadable`] when such a name is a link, a gitlink or an
    /// uncitable path there, a `bunfig.toml` is there, an `.npmrc` there
    /// names a pnpm hook file, a `.yarnrc.yml` there is refused or sets
    /// what the probe does not model ([`Yarnrc::modelled`]), a counted Yarn
    /// lockfile has no `.yarnrc.yml` at or above its folder that sets
    /// `nodeLinker` (Yarn's default is Plug'n'Play), a counted lockfile is
    /// of a format the probe does not read or refused, or the entries do
    /// not confirm the source. Settings files first, then lockfiles, each in
    /// ascending path order and read at most once per probe
    /// ([`Closure::recorded`]).
    fn installs<E>(
        &self,
        dir: &str,
        package: &Package,
        reads: &mut usize,
        budget: usize,
        read: &mut impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
        records: &mut Records,
    ) -> Result<Option<Loaded>, E> {
        let unreadable = Ok(Some(Loaded::Gap(ConfigGap::Unreadable)));
        let named = |path: &str| {
            let last = last_of(path);
            (LOCKFILE_NAMES.contains(&last) || SETTINGS_NAMES.contains(&last))
                && at_or_above(folder_of(path), dir)
        };
        let in_modules = |path: &str| path.split('/').any(|c| c == "node_modules");
        if self.changes.iter().any(|c| named(&c.path)) {
            return Ok(Some(Loaded::Gap(ConfigGap::ChangedByFix)));
        }
        let linked = self.tree.others.iter().any(|o| {
            let path = String::from_utf8_lossy(o.as_bytes());
            named(&path) && !in_modules(&path)
        });
        if linked {
            return unreadable;
        }
        let files: Vec<&str> = self
            .tree
            .files
            .iter()
            .map(RelativePath::as_str)
            .filter(|p| named(p) && !in_modules(p))
            .collect();
        let counted: Vec<&str> = files
            .iter()
            .copied()
            .filter(|p| LOCKFILE_NAMES.contains(&last_of(p)))
            .filter(|p| {
                !(BUN_LOCKFILES.contains(&last_of(p))
                    && workspace_member(self.manifests, self.tree, folder_of(p)))
            })
            .collect();
        let unread = counted
            .iter()
            .any(|p| UNREAD_LOCKFILES.contains(&last_of(p)));
        if counted.is_empty() || unread || files.iter().any(|p| last_of(p) == "bunfig.toml") {
            return unreadable;
        }
        // The folders of the `.yarnrc.yml` files that set `nodeLinker`.
        let mut linkers: Vec<&str> = Vec::new();
        for path in files
            .iter()
            .filter(|p| SETTINGS_NAMES.contains(&last_of(p)))
        {
            match self.recorded(path, reads, budget, read, records)? {
                None => return Ok(Some(Loaded::Over)),
                Some(Recorded::Npmrc(false)) => {}
                Some(Recorded::Yarnrc(Ok(rc))) if rc.modelled() => {
                    if rc.node_linker.is_some() {
                        linkers.push(folder_of(path));
                    }
                }
                Some(_) => return unreadable,
            }
        }
        let mut found = false;
        for path in &counted {
            let lock_dir = folder_of(path);
            let yarn = last_of(path) == "yarn.lock";
            if yarn && !linkers.iter().any(|f| at_or_above(f, lock_dir)) {
                return unreadable;
            }
            let entries = match self.recorded(path, reads, budget, read, records)? {
                None => return Ok(Some(Loaded::Over)),
                Some(Recorded::Lockfile(Ok(lock))) => lock.entries(&package.name),
                Some(_) => return unreadable,
            };
            for entry in entries {
                found = true;
                let confirmed = match entry {
                    Resolution::Registry => package.holders.is_empty(),
                    Resolution::Workspace(at) => {
                        workspace_folder(lock_dir, at).is_some_and(|f| package.holders.contains(&f))
                    }
                    Resolution::Other => false,
                };
                if !confirmed {
                    return unreadable;
                }
            }
        }
        if found { Ok(None) } else { unreadable }
    }

    /// The file of the install's record at `path`, read once per probe
    /// (#382, ADR-107 D6) and kept in `records`; `None` when the budget
    /// does not hold it. A lockfile needs [`lockfile_charge`] of
    /// [`MAX_LOCKFILE_BYTES`] reads left before it is read, and then costs
    /// [`lockfile_charge`] of its size, at most that; a settings file one
    /// read, and over [`MAX_PLACE_BYTES`] it is unreadable.
    fn recorded<'r, E>(
        &self,
        path: &str,
        reads: &mut usize,
        budget: usize,
        read: &mut impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
        records: &'r mut Records,
    ) -> Result<Option<&'r Recorded>, E> {
        if !records.contains_key(path) {
            let name = last_of(path);
            let lock = LOCKFILE_NAMES.contains(&name);
            let need = if lock {
                lockfile_charge(MAX_LOCKFILE_BYTES)
            } else {
                1
            };
            if budget.checked_sub(*reads).is_none_or(|left| left < need) {
                return Ok(None);
            }
            let record = match RelativePath::parse(path) {
                Err(_) => Recorded::Unreadable,
                Ok(rel) => {
                    let bytes = read(&rel)?;
                    let size = bytes.as_ref().map_or(0, Vec::len);
                    *reads += if lock {
                        lockfile_charge(size).min(need)
                    } else {
                        1
                    };
                    match (bytes, name) {
                        (Some(b), _) if lock => Recorded::Lockfile(lockfile(name, &b)),
                        (Some(b), _) if b.len() > MAX_PLACE_BYTES => Recorded::Unreadable,
                        (Some(b), ".yarnrc.yml") => Recorded::Yarnrc(yarnrc(&b)),
                        (Some(b), ".npmrc") => Recorded::Npmrc(npmrc_names_a_pnpmfile(&b)),
                        _ => Recorded::Unreadable,
                    }
                }
            };
            records.insert(String::from(path), record);
        }
        Ok(records.get(path))
    }

    /// The files of the package of manifest `m` that `tsc` 5.9.3 may read
    /// for the subpath `rest` (empty for the bare name) in a configuration
    /// lookup (`loadModuleFromSpecificNodeModulesDirectory`), pushed to
    /// `candidates`, and the `package.json` files whose `tsconfig` field it
    /// would follow beneath them, pushed to `nested`. With `exports`, only
    /// what `exports` names ([`export_targets`], review run 2 of PR #367,
    /// finding 2). Without, for the bare name the file its `tsconfig`
    /// field names ([`file_candidates`]) and `tsconfig.json`; for a subpath
    /// [`file_candidates`] of `<folder>/<rest>`. [`ConfigGap::Unreadable`]
    /// for every step the probe does not model exactly (review run 3 of PR
    /// #367): a package with `typesVersions` (which `tsc` applies to the
    /// bare name's lookup too, finding 3), a `tsconfig` field or a subpath
    /// that is not [`modelled`] (finding 5), a field that names nothing of
    /// the tree.
    fn package(
        m: &Manifest,
        rest: &str,
        candidates: &mut Vec<String>,
        nested: &mut Vec<String>,
    ) -> Result<(), ConfigGap> {
        if m.types_versions {
            return Err(ConfigGap::Unreadable);
        }
        if let Some(exports) = &m.exports {
            let subpath = if rest.is_empty() {
                String::from(".")
            } else {
                format!("./{rest}")
            };
            let targets = export_targets(exports, &subpath).ok_or(ConfigGap::Unreadable)?;
            candidates.extend(targets.iter().filter_map(|t| joined(&m.folder, t)));
            return Ok(());
        }
        if rest.is_empty() {
            // A configuration lookup reads the `tsconfig` field, then
            // falls back to `tsconfig.json` (review run 1 of PR #367,
            // finding 3).
            if let Some(field) = &m.tsconfig {
                let at = joined(&m.folder, field)
                    .filter(|_| !outside(field) && !field.contains('\\') && modelled(field))
                    .ok_or(ConfigGap::Unreadable)?;
                file_candidates(&at, candidates, nested);
            }
            candidates.extend(joined(&m.folder, "tsconfig.json"));
            return Ok(());
        }
        let at = joined(&m.folder, rest)
            .filter(|_| modelled(rest))
            .ok_or(ConfigGap::Unreadable)?;
        file_candidates(&at, candidates, nested);
        Ok(())
    }

    /// Whether the base holds, or the fix changes, a `pnpm-workspace.yaml`
    /// or a `.pnpmfile.cjs` outside any `node_modules` folder (review run 3
    /// of PR #367): pnpm takes overrides from the first and lets the second
    /// rewrite any dependency, so either may link a package name to a
    /// folder of the tree, and the probe reads neither.
    fn pnpm_files(&self) -> bool {
        let pnpm = |path: &[u8]| {
            let mut parts = path.split(|b| *b == b'/');
            let last = parts.next_back().unwrap_or(path);
            (last == b"pnpm-workspace.yaml" || last == b".pnpmfile.cjs")
                && !path.split(|b| *b == b'/').any(|c| c == b"node_modules")
        };
        self.tree.files.iter().any(|f| pnpm(f.as_str().as_bytes()))
            || self.tree.others.iter().any(|o| pnpm(o.as_bytes()))
            || self.changes.iter().any(|c| pnpm(c.path.as_bytes()))
    }

    /// Whether a tracked file, a link or another path the base holds, or a
    /// path the fix changes, lies at or beneath `node_modules/<name>` (or
    /// is `<name>` with an extension there) in `dir` or a folder above it,
    /// where `tsc` looks for the package `name` before any link setup made.
    fn node_modules_holds(&self, dir: &str, name: &str) -> bool {
        let parts: Vec<&str> = name.split('/').collect();
        let above = |prefix: &str| {
            prefix.is_empty() || dir == prefix || dir.starts_with(&format!("{prefix}/"))
        };
        let holds = |path: &str| {
            let components: Vec<&str> = path.split('/').collect();
            components.iter().enumerate().any(|(i, c)| {
                if *c != "node_modules" || !above(&components[..i].join("/")) {
                    return false;
                }
                let after = &components[i + 1..];
                for (j, part) in parts.iter().enumerate() {
                    let Some(at) = after.get(j) else {
                        // The path ends above the package: a link there.
                        return true;
                    };
                    if j + 1 == parts.len() {
                        return at == part || at.starts_with(&format!("{part}."));
                    }
                    if at != part {
                        return false;
                    }
                }
                false
            })
        };
        self.tree.files.iter().any(|f| holds(f.as_str()))
            || self
                .tree
                .others
                .iter()
                .any(|o| holds(&String::from_utf8_lossy(o.as_bytes())))
            || self.changes.iter().any(|c| holds(&c.path))
    }

    /// The configuration a `references` entry's `path` names, from `dir`:
    /// the file when it ends in `.json`, else the folder's `tsconfig.json`.
    fn reference(dir: &str, path: &str) -> Option<String> {
        if outside(path) {
            return None;
        }
        let at = joined(dir, path)?;
        if at.ends_with(".json") {
            Some(at)
        } else if at.is_empty() {
            Some(String::from("tsconfig.json"))
        } else {
            Some(format!("{at}/tsconfig.json"))
        }
    }

    /// The file at `path` parsed, its gap, or `Over` when `budget` reads
    /// are made; a read only for a tracked regular file the fix leaves as
    /// it is.
    fn load<E>(
        &self,
        path: &str,
        reads: &mut usize,
        budget: usize,
        read: &mut impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
        records: &mut Records,
    ) -> Result<Loaded, E> {
        use ConfigGap::{ChangedByFix, ModuleSuffixes, RootDirs, Unreadable};
        if self.changes.iter().any(|c| c.path == path) {
            return Ok(Loaded::Gap(ChangedByFix));
        }
        let Some(rel) = RelativePath::parse(path)
            .ok()
            .filter(|_| self.tracked(path))
        else {
            return Ok(Loaded::Gap(Unreadable));
        };
        if *reads >= budget {
            return Ok(Loaded::Over);
        }
        *reads += 1;
        let Some(root) = read(&rel)?.as_deref().and_then(config_object) else {
            return Ok(Loaded::Gap(Unreadable));
        };
        let folder = folder_of(path);
        let mut file = ConfigFile {
            folder: String::from(folder),
            ..ConfigFile::default()
        };
        let strings = |v: &Value| -> Option<Vec<String>> {
            v.as_array()?
                .iter()
                .map(|s| s.as_str().map(String::from))
                .collect()
        };
        if let Some(extends) = root.get("extends") {
            let specs = match extends.as_str() {
                Some(one) => vec![String::from(one)],
                None => match strings(extends) {
                    Some(all) => all,
                    None => return Ok(Loaded::Gap(Unreadable)),
                },
            };
            for spec in specs {
                let (found, package) = match self.extends(folder, &spec) {
                    Ok(found) => found,
                    Err(gap) => return Ok(Loaded::Gap(gap)),
                };
                // A package name: the install's record must say the same
                // (#382, ADR-107).
                if let Some(package) = package
                    && let Some(stop) =
                        self.installs(folder, &package, reads, budget, read, records)?
                {
                    return Ok(stop);
                }
                // An external base: judged with the closure's own
                // `include` and `files` (#347 STOP 2).
                file.external |= found.is_empty();
                file.extends.extend(found.iter().cloned());
                file.entries.push(found);
            }
        }
        for key in ["include", "files"] {
            if let Some(values) = root.get(key) {
                let Some(values) = strings(values) else {
                    return Ok(Loaded::Gap(Unreadable));
                };
                if key == "include" {
                    file.sets_include = true;
                } else {
                    file.sets_files = true;
                }
                file.compiles.extend(values);
            }
        }
        if let Some(references) = root.get("references") {
            let Some(entries) = references.as_array() else {
                return Ok(Loaded::Gap(Unreadable));
            };
            for entry in entries {
                let at = entry
                    .get("path")
                    .and_then(Value::as_str)
                    .and_then(|p| Closure::reference(folder, p));
                match at {
                    Some(at) => file.references.push(at),
                    None => return Ok(Loaded::Gap(Unreadable)),
                }
            }
        }
        let Some(options) = root.get("compilerOptions") else {
            return Ok(Loaded::File(file));
        };
        if options.as_object().is_none() {
            return Ok(Loaded::Gap(Unreadable));
        }
        if let Some(dirs) = options.get("rootDirs") {
            match dirs.as_array() {
                Some(dirs) if dirs.len() >= 2 => return Ok(Loaded::Gap(RootDirs)),
                Some(_) => {}
                None => return Ok(Loaded::Gap(Unreadable)),
            }
        }
        if let Some(suffixes) = options.get("moduleSuffixes") {
            match strings(suffixes) {
                Some(all) if all.iter().any(|s| !s.is_empty()) => {
                    return Ok(Loaded::Gap(ModuleSuffixes));
                }
                Some(_) => {}
                None => return Ok(Loaded::Gap(Unreadable)),
            }
        }
        if let Some(base) = options.get("baseUrl") {
            match base.as_str() {
                Some(base) => file.base_url = Some(String::from(base)),
                None => return Ok(Loaded::Gap(Unreadable)),
            }
        }
        if let Some(paths) = options.get("paths") {
            let Some(paths) = paths.as_object() else {
                return Ok(Loaded::Gap(Unreadable));
            };
            for (key, targets) in paths.iter() {
                let Some(targets) = strings(targets) else {
                    return Ok(Loaded::Gap(Unreadable));
                };
                let stars = |s: &str| s.matches('*').count() > 1;
                if stars(key) || targets.iter().any(|t| stars(t)) {
                    return Ok(Loaded::Gap(Unreadable));
                }
                file.paths.push((String::from(key), targets));
            }
        }
        Ok(Loaded::File(file))
    }
}

/// The module configuration of the base (#347, ADR-101 D1), read through
/// `read` from the base's checkout with at most `budget` reads, and the
/// reads made; `TooManyDropped` when the budget ends before every file of
/// the closure is read, with no read past it. The first tree-wide gap ends
/// the reading: the configuration then carries it, and what was read
/// before it does not count. A scoped gap (an external base where a read
/// file gives the configuration its `include` or `files`, [`setter`],
/// every value bounded by
/// [`scope_root`]) adds its configuration's folder and those roots to
/// [`ModuleConfig::gap_scopes`] and the reading goes on, the
/// configuration's own `baseUrl` and `paths` taken as any other's. A
/// configuration name the base holds as a link, a gitlink or an uncitable
/// path is [`ConfigGap::Unreadable`].
///
/// For each configuration `tsc` may run (every discovered file and every
/// file a `references` entry names), over its file and the files its
/// `extends` reaches: each `baseUrl`, from the folder of the file that
/// sets it, and each `paths` entry with every target taken both from every
/// `baseUrl` of the chain and from the folder of the file that declares
/// `paths` (`tsc` takes the effective `baseUrl` when one is set, else that
/// folder; a child's `baseUrl` re-bases an inherited `paths`, so the union
/// holds both); `${configDir}` is that configuration's folder.
pub(crate) fn module_config<E>(
    base_tree: &TreeFiles,
    changes: &[Change],
    manifests: &[Manifest],
    budget: usize,
    mut read: impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
) -> Result<Result<(ModuleConfig, usize), UnknownCause>, E> {
    let named = |path: &str| {
        let mut parts = path.split('/');
        let last = parts.next_back().unwrap_or(path);
        typescript_config_name(last) && !path.split('/').any(|c| c == "node_modules")
    };
    let gap = |gap: ConfigGap, reads: usize| {
        Ok(Ok((
            ModuleConfig {
                gap: Some(gap),
                ..ModuleConfig::default()
            },
            reads,
        )))
    };
    let closure = Closure {
        tree: base_tree,
        changes,
        manifests,
    };
    // A link, a gitlink or an uncitable path with a configuration's name
    // (its last component's bytes, whatever the folders' are).
    let linked = base_tree.others.iter().any(|o| {
        let bytes = o.as_bytes();
        let last = bytes.rsplit(|b| *b == b'/').next().unwrap_or(bytes);
        let in_modules = bytes.split(|b| *b == b'/').any(|c| c == b"node_modules");
        !in_modules && core::str::from_utf8(last).is_ok_and(typescript_config_name)
    });
    if linked {
        return gap(ConfigGap::Unreadable, 0);
    }
    let mut leaves: Vec<String> = base_tree
        .files
        .iter()
        .map(|f| String::from(f.as_str()))
        .filter(|p| named(p))
        .collect();
    let mut files: BTreeMap<String, ConfigFile> = BTreeMap::new();
    let mut reads = 0;
    let mut records = Records::new();
    let mut config = ModuleConfig::default();
    let mut next = 0;
    while let Some(leaf) = leaves.get(next).cloned() {
        next += 1;
        // The leaf and every file its `extends` reaches, depth first; a
        // file on the current path again is a cycle.
        let mut chain: Vec<String> = Vec::new();
        let mut stack: Vec<(String, usize)> = vec![(leaf.clone(), 0)];
        while let Some((path, at)) = stack.last().cloned() {
            if at == 0 && !files.contains_key(&path) {
                match closure.load(&path, &mut reads, budget, &mut read, &mut records)? {
                    Loaded::File(file) => {
                        files.insert(path.clone(), file);
                    }
                    Loaded::Gap(g) => return gap(g, reads),
                    Loaded::Over => return Ok(Err(UnknownCause::TooManyDropped)),
                }
            }
            if at == 0 && !chain.contains(&path) {
                chain.push(path.clone());
            }
            let parents = files.get(&path).map_or(&[][..], |f| f.extends.as_slice());
            match parents.get(at).cloned() {
                Some(parent) => {
                    if let Some(top) = stack.last_mut() {
                        top.1 += 1;
                    }
                    if stack.iter().any(|(p, _)| *p == parent) {
                        return gap(ConfigGap::Unreadable, reads);
                    }
                    stack.push((parent, 0));
                }
                None => {
                    stack.pop();
                }
            }
        }
        let leaf_folder = folder_of(&leaf);
        // An external base in the chain (#347 STOP 2): scoped to what the
        // closure's own `include` and `files` reach, with the leaf's
        // folder, when a file the probe read gives the leaf its `include`
        // or its `files` under `tsc`'s merge (an external base later in an
        // `extends` array replaces an earlier file's, review run 1 of PR
        // #367, finding 4) and every value is bounded; else the base may
        // supply them, and the gap is tree-wide.
        let chain_files = || chain.iter().filter_map(|p| files.get(p));
        if chain_files().any(|f| f.external) {
            let bounded = setter(&files, &leaf, true) == Setter::Tracked
                || setter(&files, &leaf, false) == Setter::Tracked;
            if !bounded {
                return gap(ConfigGap::ExternalBase, reads);
            }
            let mut scopes = vec![String::from(leaf_folder)];
            for file in chain_files() {
                for value in &file.compiles {
                    match scope_root(value, &file.folder, leaf_folder) {
                        Some(root) => scopes.push(root),
                        None => return gap(ConfigGap::ExternalBase, reads),
                    }
                }
            }
            for scope in scopes {
                if !config.gap_scopes.contains(&scope) {
                    config.gap_scopes.push(scope);
                }
            }
        }
        let mut bases: Vec<String> = Vec::new();
        for path in &chain {
            let Some(file) = files.get(path) else {
                continue;
            };
            for reference in &file.references {
                if !leaves.contains(reference) {
                    leaves.push(reference.clone());
                }
            }
            if let Some(base) = &file.base_url
                && let Some(at) =
                    from_root(base, &file.folder, leaf_folder).and_then(|p| joined("", &p))
            {
                if !bases.contains(&at) {
                    bases.push(at.clone());
                }
                if !config.base_urls.contains(&at) {
                    config.base_urls.push(at);
                }
            }
        }
        for path in &chain {
            let Some(file) = files.get(path) else {
                continue;
            };
            let mut dirs = bases.clone();
            if !dirs.contains(&file.folder) {
                dirs.push(file.folder.clone());
            }
            for (key, targets) in &file.paths {
                let mut resolved: Vec<String> = Vec::new();
                for target in targets {
                    for dir in &dirs {
                        if let Some(at) = from_root(target, dir, leaf_folder)
                            && !resolved.contains(&at)
                        {
                            resolved.push(at);
                        }
                    }
                }
                let entry = (key.clone(), resolved);
                if !config.paths.contains(&entry) {
                    config.paths.push(entry);
                }
            }
        }
    }
    Ok(Ok((config, reads)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Comments and trailing commas outside strings go; strings keep
    /// theirs, escapes included; CRLF lines parse.
    #[test]
    fn strip_jsonc_table() {
        for (text, want) in [
            ("{}", Some("{}")),
            (
                "{\"a\": 1, // one\n\"b\": 2}",
                Some("{\"a\": 1,  \n\"b\": 2}"),
            ),
            ("{/* x */\"a\": 1}", Some("{ \"a\": 1}")),
            ("{\"~/*\": [\"./*\"]}", Some("{\"~/*\": [\"./*\"]}")),
            ("{\"a/*b\": \"c//d\"}", Some("{\"a/*b\": \"c//d\"}")),
            ("{\"q\\\"//x\": 1}", Some("{\"q\\\"//x\": 1}")),
            ("{\"a\": [1, 2,], }", Some("{\"a\": [1, 2] }")),
            ("{\"a\": 1,\r\n}\r\n", Some("{\"a\": 1\r\n}\r\n")),
            ("{\"a\": 1 // c\r\"b\": 2}", Some("{\"a\": 1  \r\"b\": 2}")),
            ("{\"a\": 1} /*", None),
            ("{\"a\": \"b}", None),
            ("{\"a\": \"b\\", None),
        ] {
            let got = strip_jsonc(text.as_bytes()).map(|b| String::from_utf8(b).expect("UTF-8"));
            assert_eq!(got.as_deref(), want, "{text:?}");
        }
        // A line comment ends at U+2028 as in JavaScript, so the next line
        // is not swallowed (the parse then refuses the separator).
        let got = strip_jsonc("{\"a\": 1 // c\u{2028}\"b\": 2}".as_bytes()).expect("closed");
        assert!(String::from_utf8(got).expect("UTF-8").contains("\"b\": 2"));
    }

    /// The root `yarn.lock` and `.yarnrc.yml` `manifests` imply (#382): a
    /// workspace entry for every name one holds, a registry entry for every
    /// other name one declares with a registry range, Yarn's `node_modules`
    /// linker; none when `files` brings a lockfile or a `.yarnrc.yml`.
    fn implied(files: &[(&str, &str)], manifests: &[Manifest]) -> Vec<(String, String)> {
        let install = |p: &str| LOCKFILE_NAMES.contains(&last_of(p)) || last_of(p) == ".yarnrc.yml";
        if files.iter().any(|(p, _)| install(p)) {
            return Vec::new();
        }
        let held: Vec<&str> = manifests.iter().filter_map(|m| m.name.as_deref()).collect();
        let mut lock = String::from("__metadata:\n  version: 8\n");
        for m in manifests {
            if let Some(name) = &m.name {
                let at = if m.folder.is_empty() { "." } else { &m.folder };
                lock.push_str(&format!(
                    "\n\"{name}@workspace:{at}\":\n  resolution: \"{name}@workspace:{at}\"\n  linkType: soft\n"
                ));
            }
            for name in m.registry.iter().filter(|n| !held.contains(&n.as_str())) {
                let key = format!("\n\"{name}@npm:^1\":");
                if !lock.contains(&key) {
                    lock.push_str(&format!(
                        "{key}\n  resolution: \"{name}@npm:1.0.0\"\n  linkType: hard\n"
                    ));
                }
            }
        }
        vec![
            (String::from("yarn.lock"), lock),
            (
                String::from(".yarnrc.yml"),
                String::from("nodeLinker: node-modules\n"),
            ),
        ]
    }

    /// Runs [`module_config`] on `files` (path, bytes) as the base with
    /// `changes` paths changed, no manifest but `manifests`, and `budget`;
    /// the base also holds the install's record [`implied`] gives.
    fn read_config(
        files: &[(&str, &str)],
        changed: &[&str],
        manifests: &[Manifest],
        budget: usize,
    ) -> (Result<(ModuleConfig, usize), UnknownCause>, Vec<String>) {
        let implied = implied(files, manifests);
        let files: Vec<(&str, &str)> = files
            .iter()
            .copied()
            .chain(implied.iter().map(|(p, b)| (p.as_str(), b.as_str())))
            .collect();
        read_tree(&files, &[], changed, manifests, budget)
    }

    /// Runs [`module_config`] on `files` as the base, with `others` held
    /// as links or gitlinks, and nothing [`implied`] added (#382).
    fn read_tree(
        files: &[(&str, &str)],
        others: &[&str],
        changed: &[&str],
        manifests: &[Manifest],
        budget: usize,
    ) -> (Result<(ModuleConfig, usize), UnknownCause>, Vec<String>) {
        let mut tree = TreeFiles {
            files: files
                .iter()
                .map(|(p, _)| RelativePath::parse(p).expect("path"))
                .collect(),
            others: others
                .iter()
                .map(|p| boneli_app::TreePath::parse(p.as_bytes()).expect("path"))
                .collect(),
            links: Vec::new(),
        };
        tree.files
            .sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
        let changes: Vec<Change> = changed
            .iter()
            .map(|p| Change {
                path: String::from(*p),
                before: None,
                after: None,
            })
            .collect();
        let mut log = Vec::new();
        let got = module_config(&tree, &changes, manifests, budget, |p: &RelativePath| {
            log.push(String::from(p.as_str()));
            Ok::<_, ()>(
                files
                    .iter()
                    .find(|(q, _)| *q == p.as_str())
                    .map(|(_, b)| b.as_bytes().to_vec()),
            )
        })
        .expect("no read error");
        (got, log)
    }

    /// The root manifest declaring `names` with a registry range, the
    /// only way a bare name is an external base (review run 3 of PR #367).
    fn registry(names: &[&str]) -> Manifest {
        Manifest {
            registry: names.iter().map(|n| String::from(*n)).collect(),
            readable: true,
            ..Manifest::default()
        }
    }

    /// The external names the tables use, declared at the root.
    fn declared() -> Manifest {
        registry(&["expo", "@tsconfig/node20", "extbase", "@x/cfg"])
    }

    fn config(files: &[(&str, &str)]) -> ModuleConfig {
        read_config(files, &[], &[declared()], usize::MAX)
            .0
            .expect("in budget")
            .0
    }

    fn gap_of(files: &[(&str, &str)]) -> Option<ConfigGap> {
        config(files).gap
    }

    /// `extends` and `references`: an inherited `paths` is taken from the
    /// declaring folder and from the child's `baseUrl`; `${configDir}` is
    /// the leaf's folder; a package name resolves through its manifest; a
    /// reference to a folder reads its `tsconfig.json`.
    #[test]
    fn config_closure_table() {
        let got = config(&[
            (
                "base/ts.json",
                r#"{"compilerOptions": {"paths": {"~/*": ["./src/*"], "@c/*": ["${configDir}/lib/*"]}}}"#,
            ),
            (
                "apps/web/tsconfig.json",
                r#"{"extends": "../../base/ts", "compilerOptions": {"baseUrl": "."}, "references": [{"path": "../api"}]}"#,
            ),
            (
                "apps/api/tsconfig.json",
                r#"{"compilerOptions": {"baseUrl": "src"}}"#,
            ),
        ]);
        assert_eq!(got.gap, None);
        assert_eq!(got.base_urls, ["apps/api/src", "apps/web"]);
        let paths = |key: &str| -> Vec<Vec<String>> {
            got.paths
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, t)| t.clone())
                .collect()
        };
        assert!(
            paths("~/*").contains(&vec![
                String::from("apps/web/./src/*"),
                String::from("base/./src/*")
            ]),
            "{:?}",
            got.paths
        );
        assert!(paths("@c/*").contains(&vec![String::from("apps/web//lib/*")]));
        // A package's base, by its manifest.
        let manifests = [Manifest {
            folder: String::from("packages/tsconfig"),
            name: Some(String::from("@c/tsconfig")),
            readable: true,
            ..Manifest::default()
        }];
        let (got, log) = read_config(
            &[
                (
                    "packages/tsconfig/nextjs.json",
                    r#"{"compilerOptions": {"baseUrl": "."}}"#,
                ),
                (
                    "web/tsconfig.json",
                    r#"{"extends": "@c/tsconfig/nextjs.json"}"#,
                ),
            ],
            &[],
            &manifests,
            usize::MAX,
        );
        let (got, reads) = got.expect("in budget");
        // The install's record [`implied`] gives is read before the base:
        // the settings first, then the lockfile, one read each (#382).
        assert_eq!((got.gap, reads), (None, 4));
        assert_eq!(got.base_urls, ["packages/tsconfig"]);
        assert_eq!(
            log,
            [
                "web/tsconfig.json",
                ".yarnrc.yml",
                "yarn.lock",
                "packages/tsconfig/nextjs.json"
            ]
        );
        // No `paths` target above the root, absolute or with a scheme.
        let got = config(&[(
            "tsconfig.json",
            r#"{"compilerOptions": {"paths": {"a": ["/x", "file:y", "c:/z", "\\w"], "b": ["../../x"]}}}"#,
        )]);
        assert!(got.paths.contains(&(String::from("a"), Vec::new())));
        assert!(
            got.paths
                .contains(&(String::from("b"), vec![String::from("../../x")]))
        );
    }

    /// Each gap, and the shapes next to it that are none.
    #[test]
    fn config_gaps_table() {
        use ConfigGap::{ExternalBase, ModuleSuffixes, RootDirs, Unreadable};
        let big = format!("{{}}{}", " ".repeat(MAX_PLACE_BYTES));
        for (files, want) in [
            (vec![("tsconfig.json", "{}")], None),
            (vec![("tsconfig.json", "\u{feff}{}")], None),
            (vec![("tsconfig.json", "{ /*")], Some(Unreadable)),
            (vec![("tsconfig.json", "[]")], Some(Unreadable)),
            (vec![("tsconfig.json", "{} x")], Some(Unreadable)),
            (vec![("tsconfig.json", big.as_str())], Some(Unreadable)),
            (
                vec![("tsconfig.json", r#"{"a": 1, "a": 2}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"compilerOptions": 1}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"compilerOptions": {"baseUrl": 1}}"#)],
                Some(Unreadable),
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"paths": {"a/*/*": ["b"]}}}"#,
                )],
                Some(Unreadable),
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"paths": {"a": "b"}}}"#,
                )],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"compilerOptions": {"rootDirs": []}}"#)],
                None,
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"rootDirs": ["a"]}}"#,
                )],
                None,
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"rootDirs": ["a", "b"]}}"#,
                )],
                Some(RootDirs),
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"moduleSuffixes": [""]}}"#,
                )],
                None,
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"compilerOptions": {"moduleSuffixes": [".ios", ""]}}"#,
                )],
                Some(ModuleSuffixes),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "./missing.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "../up.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![
                    ("a/tsconfig.json", r#"{"extends": "..\\b\\c"}"#),
                    ("b/c.json", "{}"),
                ],
                None,
            ),
            (
                vec![("a/tsconfig.json", r#"{"extends": "..\\b\\c"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "."}"#)],
                Some(Unreadable),
            ),
            (
                vec![
                    ("a/tsconfig.json", r#"{"extends": ".."}"#),
                    ("tsconfig.json", "{}"),
                ],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": ""}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "c:/ts.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "C:\\ts.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "\\\\host\\ts.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "expo/../ts.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "expo/tsconfig.base"}"#)],
                Some(ExternalBase),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "expo\\tsconfig.base"}"#)],
                Some(ExternalBase),
            ),
            (
                vec![(
                    "tsconfig.json",
                    r#"{"extends": "@tsconfig/node20/tsconfig.json"}"#,
                )],
                Some(ExternalBase),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": "/etc/ts.json"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"include": "src"}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"files": ["a.ts", 1]}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"extends": 1}"#)],
                Some(Unreadable),
            ),
            (
                vec![("tsconfig.json", r#"{"references": [{"path": "./gone"}]}"#)],
                Some(Unreadable),
            ),
            (
                vec![
                    ("tsconfig.json", r#"{"extends": "./a"}"#),
                    ("a.json", r#"{"extends": "./tsconfig.json"}"#),
                ],
                Some(Unreadable),
            ),
            (
                vec![
                    ("tsconfig.json", r#"{"extends": ["./a.json", "./b.json"]}"#),
                    ("a.json", r#"{"extends": "./c.json"}"#),
                    ("b.json", r#"{"extends": "./c.json"}"#),
                    ("c.json", "{}"),
                ],
                None,
            ),
            (
                vec![
                    ("tsconfig.json", r#"{"extends": "./base.json"}"#),
                    (
                        "base.json",
                        r#"{"compilerOptions": {"rootDirs": ["a", "b"]}}"#,
                    ),
                ],
                Some(RootDirs),
            ),
            (vec![("node_modules/x/tsconfig.json", "{ /*")], None),
            (vec![("tsconfig.build.json", "{ /*")], Some(Unreadable)),
            (vec![("jsconfig.json", "{ /*")], Some(Unreadable)),
            (vec![("tsconfig.json.bak", "{ /*")], None),
        ] {
            assert_eq!(gap_of(&files), want, "{:?}", files.first());
        }
    }

    /// An external base (#347 STOP 2): scoped to the leaf's folder and the
    /// roots of every `include` and `files` value of its closure when the
    /// closure sets either and each is bounded; else tree-wide. A scoped
    /// gap keeps the reading going and keeps its own `paths`.
    #[test]
    fn external_base_scopes_table() {
        let ext = r#""extends": "expo/tsconfig.base""#;
        let one = |body: &str| format!("{{{ext}, {body}}}");
        type Row<'a> = (Vec<(&'a str, String)>, Option<ConfigGap>, &'a [&'a str]);
        let rows: Vec<Row<'_>> = vec![
            (
                vec![("app/tsconfig.json", one(r#""include": ["**/*.ts"]"#))],
                None,
                &["app"],
            ),
            (
                vec![("app/tsconfig.json", one(r#""files": ["index.ts"]"#))],
                None,
                &["app", "app/index.ts"],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": []"#))],
                None,
                &["app"],
            ),
            (
                vec![(
                    "app/tsconfig.json",
                    one(r#""include": ["src/**/*", "../shared/*.ts", "./x?/y"]"#),
                )],
                None,
                &["app", "app/src", "shared"],
            ),
            (
                vec![(
                    "app/tsconfig.json",
                    one(r#""include": ["${configDir}/lib"]"#),
                )],
                None,
                &["app", "app/lib"],
            ),
            (
                vec![("tsconfig.json", one(r#""include": ["src"]"#))],
                None,
                &["", "src"],
            ),
            (
                vec![("app/tsconfig.json", one(r#""compilerOptions": {}"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["../../x"]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["/w/**"]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["c:/w"]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["src\\**"]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["*/../.."]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![("app/tsconfig.json", one(r#""include": ["**/../x"]"#))],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            (
                vec![(
                    "app/tsconfig.json",
                    one(r#""include": ["a"], "files": ["../../b"]"#),
                )],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
            // Set in a local base, relative to that base's folder.
            (
                vec![
                    (
                        "app/tsconfig.json",
                        String::from(r#"{"extends": "../cfg/base.json"}"#),
                    ),
                    ("cfg/base.json", one(r#""include": ["src"]"#)),
                ],
                None,
                &["app", "cfg/src"],
            ),
            // The external base under a local one, `include` in the leaf.
            (
                vec![
                    (
                        "app/tsconfig.json",
                        String::from(r#"{"extends": "./b.json", "include": ["x"]}"#),
                    ),
                    ("app/b.json", format!("{{{ext}}}")),
                ],
                None,
                &["app", "app/x"],
            ),
            // `include` without an external base scopes nothing.
            (
                vec![("app/tsconfig.json", String::from(r#"{"include": ["x"]}"#))],
                None,
                &[],
            ),
            // A tree-wide gap after a scoped one ends the reading.
            (
                vec![
                    ("a/tsconfig.json", one(r#""include": ["x"]"#)),
                    ("b/tsconfig.json", format!("{{{ext}}}")),
                ],
                Some(ConfigGap::ExternalBase),
                &[],
            ),
        ];
        for (files, gap, scopes) in rows {
            let held: Vec<(&str, &str)> = files.iter().map(|(p, b)| (*p, b.as_str())).collect();
            let got = config(&held);
            assert_eq!(got.gap, gap, "{held:?}");
            assert_eq!(got.gap_scopes, scopes.to_vec(), "{held:?}");
        }
        // The scoped one keeps its own `paths`, and the next file is read.
        let got = config(&[
            (
                "app/tsconfig.json",
                r#"{"extends": "expo/x", "include": ["**"], "compilerOptions": {"paths": {"@/*": ["./*"]}}}"#,
            ),
            (
                "tsconfig.json",
                r#"{"compilerOptions": {"baseUrl": "src"}}"#,
            ),
        ]);
        assert_eq!(
            (got.gap, got.gap_scopes, got.base_urls),
            (None, vec![String::from("app")], vec![String::from("src")])
        );
        assert_eq!(
            got.paths,
            vec![(String::from("@/*"), vec![String::from("app/./*")])]
        );
    }

    /// A closure file the fix changes or removes is `ChangedByFix`, read or
    /// not; a link or an uncitable path named as a configuration is
    /// `Unreadable` with no read.
    #[test]
    fn config_changed_or_linked_table() {
        let files = [
            ("tsconfig.json", r#"{"extends": "./shared/ts.json"}"#),
            ("shared/ts.json", "{}"),
        ];
        let (got, log) = read_config(&files, &["shared/ts.json"], &[], usize::MAX);
        assert_eq!(got.expect("in budget").0.gap, Some(ConfigGap::ChangedByFix));
        assert_eq!(log, ["tsconfig.json"]);
        let tree = TreeFiles {
            files: vec![RelativePath::parse("lib/a.ts").expect("path")],
            others: vec![boneli_app::TreePath::parse(b"apps/tsconfig.json").expect("path")],
            links: vec![boneli_app::TreePath::parse(b"apps/tsconfig.json").expect("path")],
        };
        let mut reads = 0;
        let got = module_config(&tree, &[], &[], usize::MAX, |_: &RelativePath| {
            reads += 1;
            Ok::<_, ()>(None)
        })
        .expect("no error")
        .expect("in budget");
        assert_eq!(
            (got.0.gap, got.1, reads),
            (Some(ConfigGap::Unreadable), 0, 0)
        );
    }

    /// The budget, written out: two files fit two reads; one read fewer is
    /// `TooManyDropped` with no read past it.
    #[test]
    fn config_reads_share_the_budget() {
        let files = [("a/tsconfig.json", "{}"), ("b/tsconfig.json", "{}")];
        let (got, log) = read_config(&files, &[], &[], 2);
        assert_eq!(got.expect("in budget").1, 2);
        assert_eq!(log.len(), 2);
        let (got, log) = read_config(&files, &[], &[], 1);
        assert_eq!(got, Err(UnknownCause::TooManyDropped));
        assert_eq!(log.len(), 1);
    }

    /// Review run 1 of PR #367, findings 1 and 3: the `extends` candidates
    /// a fix's change counts at. A relative path: the written one, then
    /// with `.json`, up to the one the base resolves to, both when it
    /// resolves to none, and a folder above them (a link the fix adds); a
    /// package name: every candidate, its `tsconfig` field's among them.
    #[test]
    fn extends_candidates_changed_table() {
        let cfg = |field: Option<&str>| Manifest {
            folder: String::from("packages/cfg"),
            name: Some(String::from("@x/cfg")),
            tsconfig: field.map(String::from),
            readable: true,
            ..Manifest::default()
        };
        type Row<'a> = (
            &'a str,
            Vec<(&'a str, &'a str)>,
            Option<&'a str>,
            &'a str,
            Option<ConfigGap>,
        );
        let rel = r#"{"extends": "./base"}"#;
        let pkg = r#"{"extends": "@x/cfg"}"#;
        let rows: Vec<Row<'_>> = vec![
            (
                "written path added",
                vec![("tsconfig.json", rel), ("base.json", "{}")],
                None,
                "base",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "taken .json changed",
                vec![("tsconfig.json", rel), ("base.json", "{}")],
                None,
                "base.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "a .json after the taken path",
                vec![("tsconfig.json", rel), ("base", "{}")],
                None,
                "base.json",
                None,
            ),
            (
                "written path of none",
                vec![(
                    "tsconfig.json",
                    r#"{"extends": "./base", "include": ["x"]}"#,
                )],
                None,
                "base",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                ".json of none",
                vec![(
                    "tsconfig.json",
                    r#"{"extends": "./base", "include": ["x"]}"#,
                )],
                None,
                "base.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "a folder above",
                vec![(
                    "tsconfig.json",
                    r#"{"extends": "./gen/base.json", "include": ["x"]}"#,
                )],
                None,
                "gen",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "unrelated",
                vec![("tsconfig.json", rel), ("base.json", "{}")],
                None,
                "other.json",
                None,
            ),
            (
                "field target",
                vec![
                    ("tsconfig.json", pkg),
                    ("packages/cfg/tsconfig.json", "{}"),
                    ("packages/cfg/base.json", "{}"),
                ],
                Some("./base.json"),
                "packages/cfg/base.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "field without .json",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("./base"),
                "packages/cfg/base.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "field's folder default",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("./base"),
                "packages/cfg/base/tsconfig.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "no field",
                vec![
                    ("tsconfig.json", pkg),
                    ("packages/cfg/tsconfig.json", "{}"),
                    ("packages/cfg/base.json", "{}"),
                ],
                None,
                "packages/cfg/base.json",
                None,
            ),
            (
                "field outside",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("/etc/base.json"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
            (
                "field above the root",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("../../../base.json"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
            (
                "field with a backslash",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some(".\\base.json"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
            // Review run 3 of PR #367, finding 5: `tsc` strips `.d.ts`
            // whole and replaces `.js`, so it reads `base.json` here; the
            // probe refuses every extension but `.json`.
            (
                "field .d.ts",
                vec![
                    ("tsconfig.json", pkg),
                    ("packages/cfg/tsconfig.json", "{}"),
                    ("packages/cfg/base.json", "{}"),
                ],
                Some("./base.d.ts"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
            (
                "field .js",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("./base.js"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
            (
                "field with another extension",
                vec![("tsconfig.json", pkg), ("packages/cfg/tsconfig.json", "{}")],
                Some("./base.v2"),
                "x",
                Some(ConfigGap::Unreadable),
            ),
        ];
        for (name, files, field, changed, want) in rows {
            let (got, _) = read_config(&files, &[changed], &[cfg(field)], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{name}");
        }
        // The field's file is read, and so is `tsconfig.json`, the union
        // (the latter first, as a discovered file of its own).
        let files = [
            ("tsconfig.json", pkg),
            (
                "packages/cfg/tsconfig.json",
                r#"{"compilerOptions": {"baseUrl": "a"}}"#,
            ),
            (
                "packages/cfg/base.json",
                r#"{"compilerOptions": {"baseUrl": "b"}}"#,
            ),
        ];
        let (got, log) = read_config(&files, &[], &[cfg(Some("./base.json"))], usize::MAX);
        assert_eq!(
            got.expect("in budget").0.base_urls,
            ["packages/cfg/a", "packages/cfg/b"]
        );
        assert_eq!(
            log,
            [
                "packages/cfg/tsconfig.json",
                "tsconfig.json",
                ".yarnrc.yml",
                "yarn.lock",
                "packages/cfg/base.json"
            ]
        );
    }

    /// Review run 1 of PR #367, finding 2: an `extends` candidate beneath a
    /// folder the base holds as a link is a tree-wide gap, read or not.
    #[test]
    fn extends_through_a_link_table() {
        for (extends, link, want) in [
            ("./shared/base.json", "shared", Some(ConfigGap::Unreadable)),
            ("./shared/deep/base", "shared", Some(ConfigGap::Unreadable)),
            (
                "./shared/base.json",
                "shared/base.json",
                Some(ConfigGap::Unreadable),
            ),
            ("./shared/base.json", "other", None),
            ("./shared/base.json", "shared2", None),
        ] {
            let text = format!(r#"{{"extends": "{extends}", "include": ["src"]}}"#);
            let at = boneli_app::TreePath::parse(format!("app/{link}").as_bytes()).expect("path");
            let tree = TreeFiles {
                files: ["app/shared/base.json", "app/tsconfig.json"]
                    .iter()
                    .filter(|p| p.as_bytes() != at.as_bytes())
                    .map(|p| RelativePath::parse(p).expect("path"))
                    .collect(),
                others: vec![at.clone()],
                links: vec![at],
            };
            let got = module_config(&tree, &[], &[], usize::MAX, |p: &RelativePath| {
                let leaf = p.as_str() == "app/tsconfig.json";
                Ok::<_, ()>(Some(
                    if leaf {
                        text.clone()
                    } else {
                        String::from("{}")
                    }
                    .into_bytes(),
                ))
            })
            .expect("no error")
            .expect("in budget")
            .0;
            assert_eq!(got.gap, want, "{extends} {link}");
        }
    }

    /// Review run 1 of PR #367, finding 4: who gives the configuration its
    /// `include` and `files` under `tsc`'s merge decides whether an
    /// external base's gap is scoped. Checked against `tsc` 5.9.3: a later
    /// `extends` entry's value replaces an earlier one's, the child's own
    /// wins (an empty list too); `include` and `files` apart.
    #[test]
    fn external_base_setter_table() {
        let ext = "extbase/tsconfig.json";
        type Row<'a> = (&'a str, Vec<(&'a str, String)>, Option<ConfigGap>);
        let rows: Vec<Row<'_>> = vec![
            (
                "tracked then external",
                vec![
                    (
                        "app/tsconfig.json",
                        format!(r#"{{"extends": ["./t.json", "{ext}"]}}"#),
                    ),
                    ("app/t.json", String::from(r#"{"include": ["src"]}"#)),
                ],
                Some(ConfigGap::ExternalBase),
            ),
            (
                "external then tracked",
                vec![
                    (
                        "app/tsconfig.json",
                        format!(r#"{{"extends": ["{ext}", "./t.json"]}}"#),
                    ),
                    ("app/t.json", String::from(r#"{"include": ["src"]}"#)),
                ],
                None,
            ),
            (
                "own over a later external",
                vec![
                    (
                        "app/tsconfig.json",
                        format!(r#"{{"extends": ["./t.json", "{ext}"], "include": []}}"#),
                    ),
                    ("app/t.json", String::from("{}")),
                ],
                None,
            ),
            (
                "files from a later tracked entry",
                vec![
                    (
                        "app/tsconfig.json",
                        format!(r#"{{"extends": ["{ext}", "./t.json"]}}"#),
                    ),
                    ("app/t.json", String::from(r#"{"files": ["a.ts"]}"#)),
                ],
                None,
            ),
            (
                "a later entry that sets nothing",
                vec![
                    (
                        "app/tsconfig.json",
                        String::from(r#"{"extends": ["./t.json", "./u.json"]}"#),
                    ),
                    (
                        "app/t.json",
                        format!(r#"{{"extends": "{ext}", "include": ["src"]}}"#),
                    ),
                    ("app/u.json", String::from("{}")),
                ],
                None,
            ),
            (
                "a later entry over an external",
                vec![
                    (
                        "app/tsconfig.json",
                        String::from(r#"{"extends": ["./t.json", "./u.json"]}"#),
                    ),
                    ("app/t.json", String::from(r#"{"include": ["src"]}"#)),
                    ("app/u.json", format!(r#"{{"extends": "{ext}"}}"#)),
                ],
                Some(ConfigGap::ExternalBase),
            ),
            (
                "an external above the setter",
                vec![
                    (
                        "app/tsconfig.json",
                        String::from(r#"{"extends": "./t.json"}"#),
                    ),
                    (
                        "app/t.json",
                        format!(r#"{{"extends": "{ext}", "include": ["src"]}}"#),
                    ),
                ],
                None,
            ),
        ];
        for (name, files, want) in rows {
            let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
            assert_eq!(gap_of(&files), want, "{name}");
        }
        // Package candidates that disagree: `@x/cfg` may be either file
        // (two conditions of `exports`).
        let manifests = [
            Manifest {
                folder: String::from("packages/cfg"),
                name: Some(String::from("@x/cfg")),
                exports: Some(vec![
                    (String::from("."), String::from("./main.json")),
                    (String::from("."), String::from("./tsconfig.json")),
                ]),
                readable: true,
                ..Manifest::default()
            },
            // `@x/cfg` is held here, so declared `workspace:` only (review
            // run 1 of PR #387, finding 3).
            registry(&["extbase"]),
        ];
        for (main, want) in [
            (r#"{"include": ["a"]}"#, None),
            ("{}", Some(ConfigGap::ExternalBase)),
        ] {
            let files = [
                (
                    "app/tsconfig.json",
                    r#"{"extends": ["extbase/tsconfig.json", "@x/cfg"]}"#,
                ),
                ("packages/cfg/tsconfig.json", r#"{"include": ["a"]}"#),
                ("packages/cfg/main.json", main),
            ];
            let (got, _) = read_config(&files, &[], &manifests, usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{main}");
        }
    }

    /// Review run 3 of PR #367: an override key names a package where the
    /// name stands with no package-name character beside it.
    #[test]
    fn key_names_table() {
        for (key, name, want) in [
            ("b", "b", true),
            ("**/b", "b", true),
            ("a>b@1", "b", true),
            ("b@1.0.0", "b", true),
            ("a/b", "a", true),
            ("@x/cfg@1", "@x/cfg", true),
            ("@x/cfg", "cfg", true),
            ("", "b", true),
            ("b-x", "b", false),
            ("xb", "b", false),
            ("b.js", "b", false),
            ("b_2", "b", false),
            ("~b", "b", false),
            ("a", "b", false),
        ] {
            assert_eq!(key_names(key, name), want, "{key} {name}");
        }
    }

    /// Review run 3 of PR #367, findings 4 and 5: the lookups the probe
    /// models, `.json` or no extension.
    #[test]
    fn modelled_table() {
        for (path, want) in [
            ("a/base.json", true),
            ("a/base", true),
            ("base.json.json", true),
            ("a.b/base", true),
            ("a/base.d.ts", false),
            ("a/base.js", false),
            ("a/base.ts", false),
            ("a/tsconfig.base", false),
            ("a/base.jsonc", false),
        ] {
            assert_eq!(modelled(path), want, "{path}");
        }
    }

    /// Review run 2 of PR #367: the package name and subpath of a bare
    /// `extends` as `tsc`'s `parsePackageName` splits it, and the forms
    /// that are no bare name.
    #[test]
    fn package_name_table() {
        for (spec, want) in [
            ("expo", Some(("expo", ""))),
            ("expo/tsconfig.base", Some(("expo", "tsconfig.base"))),
            ("@x/cfg", Some(("@x/cfg", ""))),
            ("@x/cfg/a/b.json", Some(("@x/cfg", "a/b.json"))),
            ("@x", Some(("@x", ""))),
            ("", None),
            ("/abs", None),
            (".", None),
            ("..", None),
            (".hidden", None),
            ("c:/x", None),
            ("http://x", None),
            ("a//b", None),
            ("a/./b", None),
            ("a/../b", None),
            ("a/", None),
            ("@x/", None),
            ("#cfg", None),
            ("#cfg/a.json", None),
        ] {
            assert_eq!(package_name(spec), want, "{spec}");
        }
    }

    /// Review run 2 of PR #367, finding 2: what `exports` gives a subpath
    /// in a configuration lookup, checked against `tsc` 5.9.3 for the
    /// wildcard, the pattern with a head, the folder key and conditions.
    #[test]
    fn export_targets_table() {
        let e = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, t)| (String::from(*k), String::from(*t)))
                .collect()
        };
        let wild = e(&[("./*", "./c/*.json")]);
        for (exports, subpath, want) in [
            (wild.clone(), "./base", Some(vec!["./c/base.json"])),
            (wild.clone(), ".", Some(vec![])),
            (e(&[(".", "./m.json")]), ".", Some(vec!["./m.json"])),
            (e(&[(".", "./m.json")]), "./m", Some(vec![])),
            (
                e(&[("./base", "./exact.json"), ("./*", "./c/*.json")]),
                "./base",
                Some(vec!["./exact.json"]),
            ),
            (
                e(&[("./b-*", "./c/b-*.json"), ("./*", "./d/*.json")]),
                "./b-x",
                Some(vec!["./c/b-x.json", "./d/b-x.json"]),
            ),
            (
                e(&[("./*.json", "./c/*.json")]),
                "./x.json",
                Some(vec!["./c/x.json"]),
            ),
            (e(&[("./*.json", "./c/*.json")]), "./x", Some(vec![])),
            (
                e(&[("./", "./c/")]),
                "./a/b.json",
                Some(vec!["./c/a/b.json"]),
            ),
            (e(&[("./", "./c")]), "./b.json", Some(vec![])),
            (e(&[("./a*a", "./c/*.json")]), "./a", None),
            (e(&[("./*/*", "./c/*.json")]), "./a/b", None),
            // Review run 3 of PR #367, finding 4: a target `tsc` reads no
            // file from, or another file than written, is unmodelled.
            (e(&[("./*", "./c/*")]), "./base", None),
            (e(&[("./*", "c/*.json")]), "./base", None),
            (e(&[("./*", "./c/../*.json")]), "./base", None),
            (e(&[("./*", "./node_modules/*.json")]), "./base", None),
            (e(&[("./base", "./c/base.js")]), "./base", None),
            (e(&[("./base", "./c/base.d.ts")]), "./base", None),
            (
                e(&[("./base", "./c/base.js"), ("./base", "./c/other.json")]),
                "./base",
                None,
            ),
            // Only the targets of a key that matches count.
            (
                e(&[("./base", "./c/base.json"), ("./other", "./c/o.js")]),
                "./base",
                Some(vec!["./c/base.json"]),
            ),
            (
                e(&[("./a*b", "./c/*.json")]),
                "./a*b",
                Some(vec!["./c/*.json"]),
            ),
        ] {
            let want = want.map(|w| w.into_iter().map(String::from).collect::<Vec<_>>());
            assert_eq!(
                export_targets(&exports, subpath),
                want,
                "{exports:?} {subpath}"
            );
        }
    }

    /// Review run 2 of PR #367: a package name is no external base when a
    /// tracked file, a link or a fix's path lies at `node_modules/<name>`
    /// in the configuration's folder or above it.
    #[test]
    fn node_modules_copy_table() {
        let leaf = r#"{"extends": "@x/cfg/base", "include": ["src"]}"#;
        for (held, gap) in [
            (
                "app/node_modules/@x/cfg/base.json",
                Some(ConfigGap::Unreadable),
            ),
            (
                "node_modules/@x/cfg/package.json",
                Some(ConfigGap::Unreadable),
            ),
            ("node_modules/@x/cfg.json", Some(ConfigGap::Unreadable)),
            ("node_modules/@x/cfg", Some(ConfigGap::Unreadable)),
            ("node_modules/@x", Some(ConfigGap::Unreadable)),
            ("node_modules", Some(ConfigGap::Unreadable)),
            ("node_modules/@x/cfgx/base.json", None),
            ("node_modules/@y/cfg/base.json", None),
            ("lib/node_modules/@x/cfg/base.json", None),
            ("ap/node_modules/@x/cfg/base.json", None),
            ("node_modules/x/cfg/base.json", None),
        ] {
            let files = [("app/tsconfig.json", leaf), (held, "{}")];
            assert_eq!(gap_of(&files), gap, "{held}");
            let (got, _) = read_config(&files[..1], &[held], &[declared()], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, gap, "{held} changed");
        }
    }

    /// Review run 2 of PR #367: a package name a manifest holds reads the
    /// files `tsc` 5.9.3 may read, and is unreadable when none is tracked;
    /// any unreadable manifest makes every package name unreadable.
    #[test]
    fn package_extends_table() {
        let cfg = |exports: Option<&[(&str, &str)]>, versions: bool| Manifest {
            folder: String::from("packages/cfg"),
            name: Some(String::from("@x/cfg")),
            exports: exports.map(|e| {
                e.iter()
                    .map(|(k, t)| (String::from(*k), String::from(*t)))
                    .collect()
            }),
            types_versions: versions,
            readable: true,
            ..Manifest::default()
        };
        let leaf = |spec: &str| format!(r#"{{"extends": "{spec}", "include": ["src"]}}"#);
        type Row<'a> = (
            &'a str,
            String,
            Vec<&'a str>,
            Vec<Manifest>,
            Option<ConfigGap>,
            &'a str,
        );
        let rows: Vec<Row<'_>> = vec![
            (
                "subpath",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, false)],
                None,
                "packages/cfg/base.json",
            ),
            (
                "subpath with .json",
                leaf("@x/cfg/base.json"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, false)],
                None,
                "packages/cfg/base.json",
            ),
            (
                "subpath .json.json",
                leaf("@x/cfg/base.json"),
                vec!["packages/cfg/base.json.json"],
                vec![cfg(None, false)],
                None,
                "packages/cfg/base.json.json",
            ),
            // Review run 3 of PR #367, finding 5: an extension `tsc`
            // replaces or strips is unmodelled.
            (
                "subpath with another extension",
                leaf("@x/cfg/base.v2"),
                vec!["packages/cfg/base.json", "packages/cfg/base.v2.json"],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "subpath .d.ts",
                leaf("@x/cfg/base.d.ts"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "subpath .js",
                leaf("@x/cfg/base.js"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "subpath folder",
                leaf("@x/cfg/sub"),
                vec!["packages/cfg/sub/tsconfig.json"],
                vec![cfg(None, false)],
                None,
                "packages/cfg/sub/tsconfig.json",
            ),
            (
                "subpath written without .json is no file",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/base"],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "nested package.json",
                leaf("@x/cfg/sub"),
                vec![
                    "packages/cfg/sub/tsconfig.json",
                    "packages/cfg/sub/package.json",
                ],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "typesVersions",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, true)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            // Review run 3 of PR #367, finding 3: `tsc` maps the bare
            // name's `tsconfig` through `typesVersions` too, so any
            // package with it is unmodelled, `exports` or not.
            (
                "typesVersions, bare",
                leaf("@x/cfg"),
                vec!["packages/cfg/tsconfig.json"],
                vec![cfg(None, true)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "typesVersions beside exports",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/c/base.json"],
                vec![cfg(Some(&[("./*", "./c/*.json")]), true)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "exports beside nothing else",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/c/base.json"],
                vec![cfg(Some(&[("./*", "./c/*.json")]), false)],
                None,
                "packages/cfg/c/base.json",
            ),
            (
                "exports alone",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/base.json"],
                vec![cfg(Some(&[("./*", "./c/*.json")]), false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "exports, unmodelled key",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/c/base.json"],
                vec![cfg(
                    Some(&[("./*/*", "./c/*.json"), ("./*", "./c/*.json")]),
                    false,
                )],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "bare through exports",
                leaf("@x/cfg"),
                vec!["packages/cfg/tsconfig.json"],
                vec![cfg(Some(&[("./x", "./x.json")]), false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "bare",
                leaf("@x/cfg"),
                vec!["packages/cfg/tsconfig.json"],
                vec![cfg(None, false)],
                None,
                "packages/cfg/tsconfig.json",
            ),
            (
                "bare, nothing",
                leaf("@x/cfg"),
                vec!["packages/cfg/base.json"],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "an unreadable manifest elsewhere",
                leaf("@x/cfg/base"),
                vec!["packages/cfg/base.json"],
                vec![
                    cfg(None, false),
                    Manifest {
                        folder: String::from("other"),
                        ..Manifest::default()
                    },
                ],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "an unreadable manifest, external name",
                leaf("expo/tsconfig.base"),
                vec![],
                vec![Manifest {
                    folder: String::from("other"),
                    ..Manifest::default()
                }],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "external name",
                leaf("expo/tsconfig.base"),
                vec![],
                vec![cfg(None, false), registry(&["expo"])],
                None,
                "",
            ),
            (
                "external name declared nowhere",
                leaf("expo/tsconfig.base"),
                vec![],
                vec![cfg(None, false)],
                Some(ConfigGap::Unreadable),
                "",
            ),
            (
                "a subpath import",
                leaf("#cfg"),
                vec!["cfg.json"],
                vec![cfg(None, false), registry(&["#cfg"])],
                Some(ConfigGap::Unreadable),
                "",
            ),
        ];
        for (name, text, held, manifests, gap, read) in rows {
            let mut files: Vec<(&str, &str)> = vec![("app/tsconfig.json", text.as_str())];
            files.extend(held.iter().map(|h| (*h, "{}")));
            let (got, log) = read_config(&files, &[], &manifests, usize::MAX);
            let got = got.expect("in budget").0;
            assert_eq!(got.gap, gap, "{name}");
            if gap.is_none() && !read.is_empty() {
                assert!(log.iter().any(|l| l == read), "{name}: {log:?}");
            }
        }
        // Changes: every candidate of a package counts, the nested
        // `package.json` too; a path no candidate is does not.
        for (changed, gap) in [
            ("packages/cfg/sub.json", Some(ConfigGap::ChangedByFix)),
            (
                "packages/cfg/sub/tsconfig.json",
                Some(ConfigGap::ChangedByFix),
            ),
            (
                "packages/cfg/sub/package.json",
                Some(ConfigGap::ChangedByFix),
            ),
            ("packages/cfg/sub", Some(ConfigGap::ChangedByFix)),
            ("packages/cfg/other.json", None),
        ] {
            let files = [
                (
                    "app/tsconfig.json",
                    r#"{"extends": "@x/cfg/sub", "include": ["src"]}"#,
                ),
                ("packages/cfg/sub/tsconfig.json", "{}"),
            ];
            let (got, _) = read_config(&files, &[changed], &[cfg(None, false)], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, gap, "{changed}");
        }
    }

    // ------------------------------------- #382: the install's record ---

    /// Yarn's `node_modules` linker, as Cal.diy sets it.
    const RC: &str = "nodeLinker: node-modules\n";

    /// A Yarn berry lockfile of `(key, resolution, linkType)` entries.
    fn ylock(entries: &[(&str, &str, &str)]) -> String {
        let mut out = String::from("__metadata:\n  version: 8\n  cacheKey: 10\n");
        for (key, resolution, link) in entries {
            out.push_str(&format!(
                "\n\"{key}\":\n  version: 1.0.0\n  resolution: \"{resolution}\"\n  linkType: {link}\n"
            ));
        }
        out
    }

    /// `expo` from the registry, and linked from a folder, in Yarn's form.
    const EXPO_REG: (&str, &str, &str) = ("expo@npm:^55", "expo@npm:55.0.0", "hard");
    const EXPO_LINK: (&str, &str, &str) = (
        "expo@npm:^55",
        "expo@portal:vendor/expo::locator=r%40workspace%3A.",
        "soft",
    );

    /// A bun text lockfile with `expo` as `entry`.
    fn bunlock(entry: &str) -> String {
        format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{}},\n  \"packages\": {{\n    \"expo\": {entry},\n  }},\n}}\n"
        )
    }

    const BUN_REG: &str = r#"["expo@55.0.0", "", {}, "sha512-A"]"#;
    const BUN_FILE: &str = r#"["expo@file:../vendor/expo", {}]"#;

    /// An npm `lockfileVersion` 3 file with `node_modules/expo` as `entry`.
    fn npmlock(entry: &str) -> String {
        format!(
            r#"{{"lockfileVersion": 3, "packages": {{"": {{}}, "node_modules/expo": {entry}}}}}"#
        )
    }

    const NPM_REG: &str = r#"{"version": "55.0.0", "resolved": "https://registry.npmjs.org/expo/-/expo-55.0.0.tgz", "integrity": "sha512-A"}"#;

    /// The configuration with an external base and no `include`: a
    /// confirmed base is ADR-101's tree-wide `ExternalBase`, anything
    /// else `Unreadable`.
    const APP: (&str, &str) = (
        "app/tsconfig.json",
        r#"{"extends": "expo/tsconfig.base", "compilerOptions": {}}"#,
    );

    /// Which lockfiles count for a configuration, and what makes them
    /// unreadable (#382, ADR-107 D1 to D4).
    #[test]
    fn counted_lockfiles_table() {
        let reg = ylock(&[EXPO_REG]);
        let link = ylock(&[EXPO_LINK]);
        let other = ylock(&[("x@npm:^1", "x@npm:1.0.0", "hard")]);
        let ext = Some(ConfigGap::ExternalBase);
        let bad = Some(ConfigGap::Unreadable);
        let members = Manifest {
            workspaces: Some(vec![String::from("apps/*")]),
            has_workspaces: true,
            ..declared()
        };
        // bun gives the root up when a member has no name (review run 1
        // of PR #387).
        let app = Manifest {
            folder: String::from("apps/app"),
            name: Some(String::from("app")),
            readable: true,
            ..Manifest::default()
        };
        let member_app = (
            "apps/app/tsconfig.json",
            r#"{"extends": "expo/tsconfig.base", "compilerOptions": {}}"#,
        );
        type Row<'a> = (
            &'a str,
            Vec<(&'a str, String)>,
            Vec<&'a str>,
            Option<ConfigGap>,
        );
        let rows: Vec<Row<'_>> = vec![
            (
                "root",
                vec![("yarn.lock", reg.clone()), (".yarnrc.yml", RC.into())],
                vec![],
                ext,
            ),
            (
                "in C",
                vec![
                    ("app/yarn.lock", reg.clone()),
                    ("app/.yarnrc.yml", RC.into()),
                ],
                vec![],
                ext,
            ),
            ("none", vec![], vec![], bad),
            (
                "below C only",
                vec![
                    ("app/sub/yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                ],
                vec![],
                bad,
            ),
            (
                "sibling only",
                vec![("lib/yarn.lock", reg.clone()), (".yarnrc.yml", RC.into())],
                vec![],
                bad,
            ),
            (
                "linked at the root, registry in C",
                vec![
                    ("yarn.lock", link.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("app/bun.lock", bunlock(BUN_REG)),
                ],
                vec![],
                bad,
            ),
            (
                "registry in one, linked in another",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("app/bun.lock", bunlock(BUN_FILE)),
                ],
                vec![],
                bad,
            ),
            (
                "the Expo shape: absent at the root, registry in C",
                vec![
                    ("yarn.lock", other.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("app/bun.lock", bunlock(BUN_REG)),
                ],
                vec![],
                ext,
            ),
            (
                "absent from every one",
                vec![("yarn.lock", other.clone()), (".yarnrc.yml", RC.into())],
                vec![],
                bad,
            ),
            (
                "npm",
                vec![("package-lock.json", npmlock(NPM_REG))],
                vec![],
                ext,
            ),
            (
                "npm shrinkwrap linked",
                vec![(
                    "npm-shrinkwrap.json",
                    npmlock(r#"{"link": true, "resolved": "vendor/expo"}"#),
                )],
                vec![],
                bad,
            ),
            ("bun", vec![("bun.lock", bunlock(BUN_REG))], vec![], ext),
            (
                "pnpm",
                vec![("pnpm-lock.yaml", String::from("lockfileVersion: '9.0'\n"))],
                vec![],
                bad,
            ),
            (
                "bun binary",
                vec![("bun.lockb", String::from("#!/usr/bin/env bun\n"))],
                vec![],
                bad,
            ),
            (
                "look-alike names are no lockfiles",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("Yarn.lock", link.clone()),
                    ("app/yarn.lock.orig", link.clone()),
                    ("app/bun.lock.json", bunlock(BUN_FILE)),
                ],
                vec![],
                ext,
            ),
            (
                "a lockfile name held as a link",
                vec![("yarn.lock", reg.clone()), (".yarnrc.yml", RC.into())],
                vec!["app/bun.lock"],
                bad,
            ),
            (
                "a settings name held as a link",
                vec![("yarn.lock", reg.clone()), (".yarnrc.yml", RC.into())],
                vec!["app/.npmrc"],
                bad,
            ),
            (
                "a link below C",
                vec![("yarn.lock", reg.clone()), (".yarnrc.yml", RC.into())],
                vec!["app/sub/bun.lock"],
                ext,
            ),
            (
                "a bunfig.toml above",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("bunfig.toml", String::new()),
                ],
                vec![],
                bad,
            ),
            (
                "a bunfig.toml in C",
                vec![
                    ("bun.lock", bunlock(BUN_REG)),
                    ("app/bunfig.toml", String::new()),
                ],
                vec![],
                bad,
            ),
            (
                "a bunfig.toml below C",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("app/sub/bunfig.toml", String::new()),
                ],
                vec![],
                ext,
            ),
            (
                "Yarn without settings",
                vec![("yarn.lock", reg.clone())],
                vec![],
                bad,
            ),
            (
                "Yarn without nodeLinker",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", String::from("enableGlobalCache: false\n")),
                ],
                vec![],
                bad,
            ),
            (
                "nodeLinker only below the lockfile",
                vec![("yarn.lock", reg.clone()), ("app/.yarnrc.yml", RC.into())],
                vec![],
                bad,
            ),
            (
                "plugins in C below the lockfile",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", RC.into()),
                    ("app/.yarnrc.yml", String::from("plugins:\n  - x.cjs\n")),
                ],
                vec![],
                bad,
            ),
            (
                "a refused .yarnrc.yml",
                vec![
                    ("yarn.lock", reg.clone()),
                    (".yarnrc.yml", format!("{RC}{RC}")),
                ],
                vec![],
                bad,
            ),
            (
                "an .npmrc with a pnpmfile",
                vec![
                    ("package-lock.json", npmlock(NPM_REG)),
                    (".npmrc", String::from("pnpmfile=x.cjs\n")),
                ],
                vec![],
                bad,
            ),
            (
                "an .npmrc without",
                vec![
                    ("package-lock.json", npmlock(NPM_REG)),
                    ("app/.npmrc", String::from("engine-strict=true\n")),
                ],
                vec![],
                ext,
            ),
            (
                "settings below C are not read",
                vec![
                    ("package-lock.json", npmlock(NPM_REG)),
                    ("app/sub/.npmrc", String::from("pnpmfile=x\n")),
                ],
                vec![],
                ext,
            ),
            (
                "a refused lockfile",
                vec![
                    ("yarn.lock", format!("{reg}{reg}")),
                    (".yarnrc.yml", RC.into()),
                ],
                vec![],
                bad,
            ),
        ];
        for (name, files, others, want) in rows {
            let mut all: Vec<(&str, &str)> = vec![APP];
            all.extend(files.iter().map(|(p, b)| (*p, b.as_str())));
            let (got, _) = read_tree(&all, &others, &[], &[declared()], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{name}");
        }
        // A workspace member's own bun lockfile is not counted, its other
        // lockfiles are (decision 2 of #382).
        for (name, extra, want) in [
            (
                "member bun.lock",
                ("apps/app/bun.lock", bunlock(BUN_FILE)),
                ext,
            ),
            (
                "member bun.lockb",
                ("apps/app/bun.lockb", String::from("\0")),
                ext,
            ),
            (
                "member yarn.lock",
                ("apps/app/yarn.lock", link.clone()),
                bad,
            ),
            (
                "member package-lock.json",
                (
                    "apps/app/package-lock.json",
                    npmlock(r#"{"link": true, "resolved": "x"}"#),
                ),
                bad,
            ),
        ] {
            let files = [
                member_app,
                ("package.json", "{}"),
                ("apps/app/package.json", r#"{"name": "app"}"#),
                ("yarn.lock", reg.as_str()),
                (".yarnrc.yml", RC),
                (extra.0, extra.1.as_str()),
            ];
            let (got, _) = read_tree(
                &files,
                &[],
                &[],
                &[members.clone(), app.clone()],
                usize::MAX,
            );
            assert_eq!(got.expect("in budget").0.gap, want, "{name}");
        }
        // A lockfile inside `node_modules` is a package's own, never an
        // install's: not counted even above a configuration read from
        // there.
        for (lock, want) in [("app/node_modules/yarn.lock", ext), ("app/yarn.lock", bad)] {
            let files = [
                (
                    "app/tsconfig.json",
                    r#"{"extends": "./node_modules/local/base.json"}"#,
                ),
                (
                    "app/node_modules/local/base.json",
                    r#"{"extends": "expo/tsconfig.base", "compilerOptions": {}}"#,
                ),
                ("yarn.lock", reg.as_str()),
                (".yarnrc.yml", RC),
                (lock, link.as_str()),
            ];
            let (got, _) = read_tree(&files, &[], &[], &[declared()], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{lock}");
        }
        // A `bunfig.toml` is refused by its name, never read (ADR-107 D4).
        let files = [
            APP,
            ("yarn.lock", reg.as_str()),
            (".yarnrc.yml", RC),
            ("bunfig.toml", "[install]\n"),
        ];
        let (got, log) = read_tree(&files, &[], &[], &[declared()], usize::MAX);
        assert_eq!(got.expect("in budget").0.gap, bad);
        assert_eq!(log, ["app/tsconfig.json"]);
        // Without the member's package.json its bun lockfile counts.
        let files = [
            member_app,
            ("package.json", "{}"),
            ("yarn.lock", reg.as_str()),
            (".yarnrc.yml", RC),
            ("apps/app/bun.lockb", "\0"),
        ];
        let (got, _) = read_tree(&files, &[], &[], &[members, app], usize::MAX);
        assert_eq!(got.expect("in budget").0.gap, bad);
    }

    /// A name workspace manifests hold: every counted entry must link it
    /// to a holder's folder (#382 part 2, ADR-107 D3).
    #[test]
    fn held_name_lockfile_table() {
        let holder = Manifest {
            folder: String::from("packages/tsconfig"),
            name: Some(String::from("@c/tsconfig")),
            readable: true,
            ..Manifest::default()
        };
        let base = ("packages/tsconfig/nextjs.json", "{}");
        let web = (
            "web/tsconfig.json",
            r#"{"extends": "@c/tsconfig/nextjs.json"}"#,
        );
        let yarn = |resolution: &str| {
            ylock(&[(
                "@c/tsconfig@workspace:packages/tsconfig",
                resolution,
                "soft",
            )])
        };
        let npm = |entry: &str| {
            format!(
                r#"{{"lockfileVersion": 3, "packages": {{"": {{}}, "node_modules/@c/tsconfig": {entry}}}}}"#
            )
        };
        let bad = Some(ConfigGap::Unreadable);
        let rows: Vec<(&str, &str, String, Option<ConfigGap>)> = vec![
            (
                "Cal.diy",
                "yarn.lock",
                yarn("@c/tsconfig@workspace:packages/tsconfig"),
                None,
            ),
            (
                "another folder",
                "yarn.lock",
                yarn("@c/tsconfig@workspace:other"),
                bad,
            ),
            (
                "a climb",
                "yarn.lock",
                yarn("@c/tsconfig@workspace:../packages/tsconfig"),
                bad,
            ),
            // A `.` segment names the same folder.
            (
                "a dot segment",
                "yarn.lock",
                yarn("@c/tsconfig@workspace:./packages/tsconfig"),
                None,
            ),
            (
                "a doubled slash",
                "yarn.lock",
                yarn("@c/tsconfig@workspace:packages//tsconfig"),
                bad,
            ),
            ("empty", "yarn.lock", yarn("@c/tsconfig@workspace:"), bad),
            (
                "a registry copy beside it",
                "yarn.lock",
                format!(
                    "{}\n\"@c/tsconfig@npm:^2.0.0\":\n  resolution: \"@c/tsconfig@npm:2.0.0\"\n  linkType: hard\n",
                    yarn("@c/tsconfig@workspace:packages/tsconfig")
                ),
                bad,
            ),
            (
                "absent",
                "yarn.lock",
                ylock(&[("x@npm:^1", "x@npm:1.0.0", "hard")]),
                bad,
            ),
            (
                "npm link",
                "package-lock.json",
                npm(r#"{"link": true, "resolved": "packages/tsconfig"}"#),
                None,
            ),
            (
                "npm link above the root",
                "package-lock.json",
                npm(r#"{"link": true, "resolved": "../packages/tsconfig"}"#),
                bad,
            ),
            (
                "npm link absolute",
                "package-lock.json",
                npm(r#"{"link": true, "resolved": "/packages/tsconfig"}"#),
                bad,
            ),
            (
                "npm link with a backslash",
                "package-lock.json",
                npm(r#"{"link": true, "resolved": "packages\\tsconfig"}"#),
                bad,
            ),
            (
                "npm link with a trailing slash",
                "package-lock.json",
                npm(r#"{"link": true, "resolved": "packages/tsconfig/"}"#),
                bad,
            ),
            ("npm registry", "package-lock.json", npm(NPM_REG), bad),
            (
                "npm 2's legacy tree",
                "package-lock.json",
                String::from(
                    r#"{"lockfileVersion": 2, "packages": {"": {}, "node_modules/@c/tsconfig": {"link": true, "resolved": "packages/tsconfig"}}, "dependencies": {"@c/tsconfig": {"version": "file:packages/tsconfig"}}}"#,
                ),
                None,
            ),
            (
                "npm 2's legacy tree elsewhere",
                "package-lock.json",
                String::from(
                    r#"{"lockfileVersion": 2, "packages": {"": {}, "node_modules/@c/tsconfig": {"link": true, "resolved": "packages/tsconfig"}}, "dependencies": {"@c/tsconfig": {"version": "file:vendor/tsconfig"}}}"#,
                ),
                bad,
            ),
            (
                "bun",
                "bun.lock",
                String::from(
                    r#"{"lockfileVersion": 1, "workspaces": {}, "packages": {"@c/tsconfig": ["@c/tsconfig@workspace:packages/tsconfig"]}}"#,
                ),
                None,
            ),
        ];
        for (name, lock, text, want) in rows {
            let files = [base, web, (lock, text.as_str()), (".yarnrc.yml", RC)];
            let (got, _) = read_tree(&files, &[], &[], std::slice::from_ref(&holder), usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{name}");
        }
        // `workspace:.` from a lockfile in the holder's own folder.
        let inner = (
            "packages/tsconfig/app/tsconfig.json",
            r#"{"extends": "@c/tsconfig/nextjs.json"}"#,
        );
        let lock = ylock(&[("@c/tsconfig@workspace:.", "@c/tsconfig@workspace:.", "soft")]);
        let files = [
            base,
            inner,
            ("packages/tsconfig/yarn.lock", lock.as_str()),
            (".yarnrc.yml", RC),
        ];
        let (got, _) = read_tree(&files, &[], &[], &[holder], usize::MAX);
        assert_eq!(got.expect("in budget").0.gap, None);
    }

    /// A name workspace manifests hold must be declared `workspace:`
    /// everywhere (review run 1 of PR #387, finding 3, ADR-107 D3): a
    /// plain range in any manifest lets an install that does not follow
    /// the lockfile take a registry copy, whatever the lockfile says.
    #[test]
    fn held_name_declarations_table() {
        let holder = Manifest {
            folder: String::from("packages/tsconfig"),
            name: Some(String::from("@c/tsconfig")),
            readable: true,
            ..Manifest::default()
        };
        let lock = ylock(&[(
            "@c/tsconfig@workspace:*",
            "@c/tsconfig@workspace:packages/tsconfig",
            "soft",
        )]);
        let files = [
            ("packages/tsconfig/nextjs.json", "{}"),
            (
                "web/tsconfig.json",
                r#"{"extends": "@c/tsconfig/nextjs.json"}"#,
            ),
            ("yarn.lock", lock.as_str()),
            (".yarnrc.yml", RC),
        ];
        let declaring = |folder: &str, registry: &[&str], workspace: &[&str]| Manifest {
            folder: String::from(folder),
            readable: true,
            registry: registry.iter().map(|n| String::from(*n)).collect(),
            workspace: workspace.iter().map(|n| String::from(*n)).collect(),
            ..Manifest::default()
        };
        let bad = Some(ConfigGap::Unreadable);
        for (name, manifest, want) in [
            ("workspace:", declaring("web", &[], &["@c/tsconfig"]), None),
            (
                "a plain range",
                declaring("web", &["@c/tsconfig"], &[]),
                bad,
            ),
            (
                "both",
                declaring("web", &["@c/tsconfig"], &["@c/tsconfig"]),
                bad,
            ),
            (
                "a plain range in another folder",
                declaring("other", &["@c/tsconfig"], &[]),
                bad,
            ),
            ("another name", declaring("web", &["@c/other"], &[]), None),
        ] {
            let manifests = [holder.clone(), manifest];
            let (got, _) = read_tree(&files, &[], &[], &manifests, usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{name}");
        }
    }

    /// The fix's own change to a lockfile or a settings file at or above
    /// the configuration (#382, ADR-107 D4).
    #[test]
    fn install_files_changed_table() {
        let reg = ylock(&[EXPO_REG]);
        let files = [APP, ("yarn.lock", reg.as_str()), (".yarnrc.yml", RC)];
        for (changed, want) in [
            ("yarn.lock", Some(ConfigGap::ChangedByFix)),
            (".yarnrc.yml", Some(ConfigGap::ChangedByFix)),
            ("bunfig.toml", Some(ConfigGap::ChangedByFix)),
            ("app/bunfig.toml", Some(ConfigGap::ChangedByFix)),
            ("app/.npmrc", Some(ConfigGap::ChangedByFix)),
            ("app/package-lock.json", Some(ConfigGap::ChangedByFix)),
            ("app/bun.lockb", Some(ConfigGap::ChangedByFix)),
            ("app/pnpm-lock.yaml", Some(ConfigGap::ChangedByFix)),
            ("app/sub/yarn.lock", Some(ConfigGap::ExternalBase)),
            ("lib/bunfig.toml", Some(ConfigGap::ExternalBase)),
            ("app/Yarn.lock", Some(ConfigGap::ExternalBase)),
        ] {
            let (got, _) = read_tree(&files, &[], &[changed], &[declared()], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, want, "{changed}");
        }
    }

    /// `text` padded to `size` bytes with a comment line after its
    /// `__metadata` block.
    fn padded(text: &str, size: usize) -> String {
        let (head, tail) = text.split_at(text.find("\n\n").expect("an entry"));
        let pad = size - text.len();
        assert!(pad >= 2, "room for a comment line");
        format!("{head}\n#{}{tail}", "x".repeat(pad - 2))
    }

    /// A lockfile of exactly [`MAX_LOCKFILE_BYTES`] bytes is read, one
    /// byte more is not (#382, ADR-107 D5).
    #[test]
    fn lockfile_size_bound() {
        let reg = ylock(&[EXPO_REG]);
        for (size, want) in [
            (MAX_LOCKFILE_BYTES, ConfigGap::ExternalBase),
            (MAX_LOCKFILE_BYTES + 1, ConfigGap::Unreadable),
        ] {
            let lock = padded(&reg, size);
            assert_eq!(lock.len(), size);
            let files = [APP, ("yarn.lock", lock.as_str()), (".yarnrc.yml", RC)];
            let (got, _) = read_tree(&files, &[], &[], &[declared()], usize::MAX);
            assert_eq!(got.expect("in budget").0.gap, Some(want), "{size}");
        }
    }

    /// A lockfile needs the charge of the largest one left before it is
    /// read and then costs the charge of its own size, out of the probe's
    /// one budget (#382, ADR-107 D6).
    #[test]
    fn lockfile_reads_share_the_budget() {
        use boneli_app::check_probe::LOCKFILE_BYTES_PER_READ as PER;
        let reg = ylock(&[EXPO_REG]);
        let reserve = lockfile_charge(MAX_LOCKFILE_BYTES);
        // Before the lockfile: the configuration and `.yarnrc.yml`.
        let before = 2;
        for (size, charge) in [
            (reg.len(), 1),
            (PER, 1),
            (PER + 1, 2),
            (2 * PER, 2),
            (2 * PER + 1, 3),
            (MAX_LOCKFILE_BYTES, reserve),
        ] {
            let lock = if size == reg.len() {
                reg.clone()
            } else {
                padded(&reg, size)
            };
            let files = [APP, ("yarn.lock", lock.as_str()), (".yarnrc.yml", RC)];
            let budget = before + reserve;
            let (got, log) = read_tree(&files, &[], &[], &[declared()], budget);
            let (config, reads) = got.expect("in budget");
            assert_eq!(
                (config.gap, reads),
                (Some(ConfigGap::ExternalBase), before + charge),
                "{size}"
            );
            assert!(log.contains(&String::from("yarn.lock")));
            // One read less than the reservation: no read, spent.
            let (got, log) = read_tree(&files, &[], &[], &[declared()], budget - 1);
            assert_eq!(got.err(), Some(UnknownCause::TooManyDropped), "{size}");
            assert!(!log.contains(&String::from("yarn.lock")), "{size}");
        }
        assert_eq!(lockfile_charge(0), 1);
        assert_eq!(lockfile_charge(1), 1);
        assert_eq!(lockfile_charge(PER), 1);
        assert_eq!(lockfile_charge(PER + 1), 2);
    }

    /// Two configurations under one lockfile: one read, one charge.
    #[test]
    fn lockfile_read_once() {
        let reg = ylock(&[EXPO_REG]);
        let scoped = r#"{"extends": "expo/tsconfig.base", "include": ["src"]}"#;
        let files = [
            ("app/tsconfig.json", scoped),
            ("web/tsconfig.json", scoped),
            ("yarn.lock", reg.as_str()),
            (".yarnrc.yml", RC),
        ];
        let (got, log) = read_tree(&files, &[], &[], &[declared()], usize::MAX);
        let (config, reads) = got.expect("in budget");
        assert_eq!(config.gap, None);
        assert_eq!(config.gap_scopes, ["app", "app/src", "web", "web/src"]);
        assert_eq!(reads, 4, "{log:?}");
        assert_eq!(log.iter().filter(|p| *p == "yarn.lock").count(), 1);
        assert_eq!(log.iter().filter(|p| *p == ".yarnrc.yml").count(), 1);
    }
}
