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
//! cannot resolve to a tracked file (an external base), a closure file the
//! fix changes, a file the fix adds or changes at an `extends` candidate
//! `tsc` looks at, an `extends` candidate beneath a link. Each is
//! tree-wide but one: an external base under a configuration that a file
//! the probe read gives its `include` or `files` (`tsc`'s merge, array
//! order included), with values it can bound, is scoped to what that
//! configuration compiles, its folder and those values' roots (#347 STOP
//! 2, [`ModuleConfig::gap_scopes`]).

use std::collections::BTreeMap;

use boneli_app::check_probe::{ConfigGap, MAX_PLACE_BYTES, Manifest, ModuleConfig};
use boneli_app::{RelativePath, TreeFiles};
use boneli_domain::{Change, UnknownCause};
use boneli_json::{Limits, MAX_DEPTH, Value, parse};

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
    /// as `tsc` 5.9 resolves it: a relative path as written, then with
    /// `.json` appended when it has no such end; a package name through
    /// the workspace manifests of that name (`<folder>/<rest>`, the same
    /// with `.json`, for the bare name the file its `tsconfig` field names
    /// (with `.json` and `/tsconfig.json` too when it has no `.json` end)
    /// and `<folder>/tsconfig.json`, and what the manifest maps the path
    /// to). None for an absolute path or a package no tracked manifest
    /// holds: an external base. The gaps of [`Closure::checked`]: a
    /// candidate beneath a link, or one the fix changes, of a relative
    /// path up to the one taken, of a package name any; a `tsconfig` field
    /// that names nothing of the tree is [`ConfigGap::Unreadable`].
    fn extends(&self, dir: &str, spec: &str) -> Result<Vec<String>, ConfigGap> {
        let mut candidates = Vec::new();
        let relative =
            spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../");
        if relative {
            if let Some(path) = joined(dir, spec) {
                if !path.ends_with(".json") {
                    candidates.push(format!("{path}.json"));
                }
                candidates.insert(0, path);
            }
            // As `tsc`: the path as written when it is a file, else with
            // `.json`; with neither, it looked at both.
            let at = candidates
                .iter()
                .position(|c| self.tracked(c) || self.other(c));
            let looked = at.map_or(candidates.len(), |k| k + 1);
            self.checked(&candidates, &candidates[..looked])?;
            return Ok(at.map(|k| candidates[k].clone()).into_iter().collect());
        }
        if outside(spec) {
            return Ok(Vec::new());
        }
        for m in self.manifests {
            let Some(rest) = m.name.as_deref().and_then(|n| spec.strip_prefix(n)) else {
                continue;
            };
            if !(rest.is_empty() || rest.starts_with('/')) {
                continue;
            }
            let rest = rest.trim_start_matches('/');
            if rest.is_empty() {
                // A configuration lookup reads the `tsconfig` field, then
                // falls back to `tsconfig.json` (review run 1 of PR #367,
                // finding 3).
                if let Some(field) = &m.tsconfig {
                    let at = joined(&m.folder, field)
                        .filter(|_| !outside(field) && !field.contains('\\'))
                        .ok_or(ConfigGap::Unreadable)?;
                    if !at.ends_with(".json") {
                        candidates.push(format!("{at}.json"));
                        candidates.push(format!("{at}/tsconfig.json"));
                    }
                    candidates.push(at);
                }
                candidates.extend(joined(&m.folder, "tsconfig.json"));
            } else {
                candidates.extend(joined(&m.folder, rest));
                candidates.extend(joined(&m.folder, &format!("{rest}.json")));
            }
            for (key, target) in &m.maps {
                if key.trim_start_matches("./") == rest {
                    candidates.extend(joined(&m.folder, target));
                }
            }
        }
        // A union: every candidate counts as looked at.
        self.checked(&candidates, &candidates)?;
        let mut out: Vec<String> = Vec::new();
        for c in candidates {
            if (self.tracked(&c) || self.other(&c)) && !out.contains(&c) {
                out.push(c);
            }
        }
        Ok(out)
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
                let found = match self.extends(folder, &spec) {
                    Ok(found) => found,
                    Err(gap) => return Ok(Loaded::Gap(gap)),
                };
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
                match closure.load(&path, &mut reads, budget, &mut read)? {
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

    /// Runs [`module_config`] on `files` (path, bytes) as the base with
    /// `changes` paths changed, no manifest but `manifests`, and `budget`.
    fn read_config(
        files: &[(&str, &str)],
        changed: &[&str],
        manifests: &[Manifest],
        budget: usize,
    ) -> (Result<(ModuleConfig, usize), UnknownCause>, Vec<String>) {
        let mut tree = TreeFiles {
            files: files
                .iter()
                .map(|(p, _)| RelativePath::parse(p).expect("path"))
                .collect(),
            others: Vec::new(),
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

    fn config(files: &[(&str, &str)]) -> ModuleConfig {
        read_config(files, &[], &[], usize::MAX)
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
        assert_eq!((got.gap, reads), (None, 2));
        assert_eq!(got.base_urls, ["packages/tsconfig"]);
        assert_eq!(log, ["web/tsconfig.json", "packages/tsconfig/nextjs.json"]);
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
                Some(ExternalBase),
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
                files: vec![RelativePath::parse("app/tsconfig.json").expect("path")],
                others: vec![at.clone()],
                links: vec![at],
            };
            let got = module_config(&tree, &[], &[], usize::MAX, |_: &RelativePath| {
                Ok::<_, ()>(Some(text.clone().into_bytes()))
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
        // Package candidates that disagree: `@x/cfg` may be either file.
        let manifests = [Manifest {
            folder: String::from("packages/cfg"),
            name: Some(String::from("@x/cfg")),
            maps: vec![(String::new(), String::from("./main.json"))],
            readable: true,
            ..Manifest::default()
        }];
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
}
