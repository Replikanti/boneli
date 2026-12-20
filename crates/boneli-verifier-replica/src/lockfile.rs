//! The install's record as the per-fix probe reads it (#382, ADR-107):
//! the lockfiles that say where an install took a package-name `extends`
//! from, and the install settings that can change what it links.
//!
//! Three lockfile formats are read (ADR-107 D2, decision 1 of #382): Yarn
//! berry's `yarn.lock` (`__metadata.version` 8) by a strict line reader,
//! never as general YAML; npm's `package-lock.json` and
//! `npm-shrinkwrap.json` (`lockfileVersion` 2 and 3) and bun's text
//! `bun.lock` (`lockfileVersion` 1) through `boneli-json`. Every other
//! format, and anything a reader does not take as written, is refused, and
//! the probe then counts the configuration as unreadable. Of each entry the
//! readers keep only what it installs the name as: a registry copy, a
//! workspace link to a folder, or anything else.

use std::collections::{BTreeMap, BTreeSet};

use boneli_app::TreeFiles;
use boneli_app::check_probe::{MAX_LOCKFILE_BYTES, Manifest};
use boneli_json::{Limits, MAX_DEPTH, Value, parse};

use crate::tsconfig::strip_jsonc;

/// The file names of the lockfiles an install of npm, Yarn, pnpm or bun
/// follows, exactly as the managers spell them (`Yarn.lock` is none).
pub(crate) const LOCKFILE_NAMES: [&str; 6] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];

/// The lockfiles of the formats the probe does not read (decision 1 of
/// #382): pnpm's, and bun's binary one.
pub(crate) const UNREAD_LOCKFILES: [&str; 2] = ["pnpm-lock.yaml", "bun.lockb"];

/// bun's lockfiles, which a workspace member's folder may hold without
/// bun reading them (decision 2 of #382).
pub(crate) const BUN_LOCKFILES: [&str; 2] = ["bun.lock", "bun.lockb"];

/// What one lockfile entry installs a name as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// A copy of that very package from a registry, at a plain version.
    Registry,
    /// A link to the workspace folder at this path, as written, relative to
    /// the lockfile's folder.
    Workspace(String),
    /// Anything else: a folder, a link, a tarball, a git source, a patch,
    /// an alias that holds another package, an entry missing a field.
    Other,
}

/// A file the readers do not take as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused;

/// A lockfile as read: every name it installs, with what each of its
/// entries for that name installs it as.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lockfile {
    entries: BTreeMap<String, Vec<Resolution>>,
}

impl Lockfile {
    /// What the entries for `name` install it as; empty when none does.
    pub(crate) fn entries(&self, name: &str) -> &[Resolution] {
        self.entries.get(name).map_or(&[], Vec::as_slice)
    }

    fn add(&mut self, name: &str, resolution: Resolution) {
        self.entries
            .entry(String::from(name))
            .or_default()
            .push(resolution);
    }
}

/// The lockfile named `file_name` from its bytes; [`Refused`] for a format
/// the probe does not read (Yarn classic, pnpm, bun's binary one, npm's
/// `lockfileVersion` 1, another Yarn berry version), over
/// [`MAX_LOCKFILE_BYTES`], or anything its reader refuses.
pub(crate) fn lockfile(file_name: &str, bytes: &[u8]) -> Result<Lockfile, Refused> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(Refused);
    }
    match file_name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm(bytes),
        "yarn.lock" => yarn_berry(bytes),
        "bun.lock" => bun_text(bytes),
        _ => Err(Refused),
    }
}

/// Whether `version` is a plain version as a registry copy carries it:
/// ASCII letters, digits, `.`, `-` and `+`, starting with a digit
/// (`55.0.0-canary-20251230-fc48ddc` is one; a range, a tag, a path or a
/// URL is none).
fn registry_version(version: &str) -> bool {
    version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
}

/// A package name as written: `name`, or `@scope/name`, each part
/// non-empty and without `/` or `@`.
fn package_name(name: &str) -> bool {
    let ok = |part: &str| !part.is_empty() && !part.contains(['/', '@']);
    match name.strip_prefix('@') {
        Some(scoped) => scoped.split_once('/').is_some_and(|(s, n)| ok(s) && ok(n)),
        None => ok(name),
    }
}

/// A descriptor or a locator, `<ident>@<rest>`, split at the `@` after its
/// package name (a scoped one runs to its second `@`); `None` when it has
/// no such `@` or no valid name before it.
fn split_ident(descriptor: &str) -> Option<(&str, &str)> {
    let from = usize::from(descriptor.starts_with('@'));
    let at = descriptor[from..].find('@')? + from;
    let ident = &descriptor[..at];
    package_name(ident).then(|| (ident, &descriptor[at + 1..]))
}

// ------------------------------------------------------------ Yarn berry ---

/// One scalar of a Yarn berry line, its text and whether it was written in
/// double quotes.
struct Scalar<'a> {
    text: &'a str,
    quoted: bool,
}

/// The first character of a plain scalar YAML would read as something
/// else: a flow collection, a block scalar, an anchor, an alias, a tag, a
/// directive, a reserved indicator, a quote, a comment or a list.
const INDICATORS: &[char] = &[
    '[', '{', ']', '}', '|', '>', '&', '*', '!', '%', '@', '`', '?', '\'', '"', '#', ',', ':', '-',
];

/// A plain scalar Yarn berry writes and YAML reads as written: not empty,
/// not starting with an indicator (`-` only when no blank follows it) or a
/// blank, with no `"`, `\`, ` #` or `: ` in it and no blank or `:` at its
/// end.
fn plain(text: &str) -> bool {
    let first = text.chars().next();
    let dash_ok = text.starts_with('-') && !text.starts_with("- ") && text != "-";
    !text.is_empty()
        && (dash_ok || !first.is_some_and(|c| INDICATORS.contains(&c) || c == ' '))
        && !text.contains(['"', '\\'])
        && !text.contains(" #")
        && !text.contains(": ")
        && !text.ends_with([' ', ':'])
}

/// A double-quoted scalar at the start of `text`: its content (no `\`, no
/// `"`) and what follows the closing quote.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let inner = text.strip_prefix('"')?;
    let end = inner.find('"')?;
    let content = &inner[..end];
    (!content.contains('\\')).then(|| (content, &inner[end + 1..]))
}

/// One content line of a Yarn berry lockfile after its indentation:
/// `<key>:` or `<key>: <value>`, each plain or double-quoted, nothing after
/// a quoted value.
fn key_value(line: &str) -> Result<(Scalar<'_>, Option<Scalar<'_>>), Refused> {
    let (key, rest) = match quoted(line) {
        Some((content, rest)) => (
            Scalar {
                text: content,
                quoted: true,
            },
            rest.strip_prefix(':').ok_or(Refused)?,
        ),
        None => {
            let (text, rest) = line.split_once(':').ok_or(Refused)?;
            if !plain(text) {
                return Err(Refused);
            }
            (
                Scalar {
                    text,
                    quoted: false,
                },
                rest,
            )
        }
    };
    if rest.is_empty() {
        return Ok((key, None));
    }
    let value = rest.strip_prefix(' ').ok_or(Refused)?;
    if let Some((content, after)) = quoted(value) {
        return if after.is_empty() {
            Ok((
                key,
                Some(Scalar {
                    text: content,
                    quoted: true,
                }),
            ))
        } else {
            Err(Refused)
        };
    }
    if !plain(value) {
        return Err(Refused);
    }
    Ok((
        key,
        Some(Scalar {
            text: value,
            quoted: false,
        }),
    ))
}

/// The entry being read: the names its key installs, the keys seen at
/// indentation 2, its `resolution` (double-quoted) and its `linkType`; of
/// `__metadata`, its plain `version`.
#[derive(Default)]
struct Entry {
    idents: Vec<String>,
    keys: BTreeSet<String>,
    resolution: Option<String>,
    link: Option<String>,
    version: Option<String>,
}

/// What the Yarn entry of `resolution` and `link` installs `name` as: a
/// registry copy only for `<name>@npm:<version>` linked `hard`, a
/// workspace link only for `<name>@workspace:<path>` linked `soft`.
fn yarn_resolution(name: &str, resolution: Option<&str>, link: Option<&str>) -> Resolution {
    let (Some(resolution), Some(link)) = (resolution, link) else {
        return Resolution::Other;
    };
    let Some((ident, rest)) = split_ident(resolution) else {
        return Resolution::Other;
    };
    if ident != name {
        return Resolution::Other;
    }
    if let Some(version) = rest.strip_prefix("npm:")
        && registry_version(version)
        && link == "hard"
    {
        return Resolution::Registry;
    }
    if let Some(path) = rest.strip_prefix("workspace:")
        && link == "soft"
    {
        return Resolution::Workspace(String::from(path));
    }
    Resolution::Other
}

/// The descriptors of a `yarn.lock` key, split as Yarn 4 splits it: at
/// every match of `/ *, */g`, a comma with the spaces around it
/// (`setupResolutions` of Yarn 4.12.0, review run 1 of PR #387). Spaces
/// at the key's ends stay.
fn yarn_key_descriptors(key: &str) -> Vec<&str> {
    let pieces: Vec<&str> = key.split(',').collect();
    let last = pieces.len() - 1;
    pieces
        .iter()
        .enumerate()
        .map(|(k, piece)| {
            let piece = if k > 0 {
                piece.trim_start_matches(' ')
            } else {
                piece
            };
            if k < last {
                piece.trim_end_matches(' ')
            } else {
                piece
            }
        })
        .collect()
}

/// Yarn berry's `yarn.lock`, read line by line as a fixed format: UTF-8,
/// line feeds only (no carriage return, tab or byte order mark); blank
/// lines and comment lines (`#` after the indentation) skipped; the
/// indentation a multiple of 2 that grows by 2 only after a `<key>:` with
/// no value; at indentation 0 `__metadata:` or a double-quoted key and
/// nothing after its `:`; every line a [`key_value`]; no duplicate key at
/// indentation 0, nor at 2 inside one entry; `__metadata.version` 8. An
/// entry's key is split as Yarn 4 splits it ([`yarn_key_descriptors`])
/// into descriptors, each naming a package ([`split_ident`]) and none in
/// the file twice (Yarn keeps the last entry of a repeated descriptor;
/// the reader refuses the file); `resolution` and `linkType` are read at indentation
/// 2 and must be ASCII. Yarn classic's `# yarn lockfile v1` is refused.
fn yarn_berry(bytes: &[u8]) -> Result<Lockfile, Refused> {
    let text = core::str::from_utf8(bytes).map_err(|_| Refused)?;
    if text.starts_with("# yarn lockfile v1")
        || text.starts_with('\u{feff}')
        || text.contains(['\r', '\t'])
    {
        return Err(Refused);
    }
    let mut out = Lockfile::default();
    let mut top: BTreeSet<String> = BTreeSet::new();
    let mut descriptors: BTreeSet<String> = BTreeSet::new();
    let mut metadata: Option<Entry> = None;
    let mut entry: Option<Entry> = None;
    let mut in_metadata = false;
    let (mut previous, mut open) = (0usize, false);
    let finish = |entry: Option<Entry>, out: &mut Lockfile| {
        if let Some(e) = entry {
            for ident in &e.idents {
                out.add(
                    ident,
                    yarn_resolution(ident, e.resolution.as_deref(), e.link.as_deref()),
                );
            }
        }
    };
    for line in text.split('\n') {
        let body = line.trim_start_matches(' ');
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let indent = line.len() - body.len();
        if indent % 2 != 0 || (indent > previous && !(open && indent == previous + 2)) {
            return Err(Refused);
        }
        let (key, value) = key_value(body)?;
        previous = indent;
        open = value.is_none();
        match indent {
            0 => {
                if value.is_some()
                    || !(key.quoted || key.text == "__metadata")
                    || !top.insert(String::from(key.text))
                {
                    return Err(Refused);
                }
                finish(entry.take(), &mut out);
                in_metadata = !key.quoted;
                if in_metadata {
                    metadata = Some(Entry::default());
                    continue;
                }
                let mut idents: Vec<String> = Vec::new();
                for descriptor in yarn_key_descriptors(key.text) {
                    let (ident, range) = split_ident(descriptor).ok_or(Refused)?;
                    if range.is_empty() || !descriptors.insert(String::from(descriptor)) {
                        return Err(Refused);
                    }
                    if !idents.iter().any(|i| i == ident) {
                        idents.push(String::from(ident));
                    }
                }
                entry = Some(Entry {
                    idents,
                    ..Entry::default()
                });
            }
            2 => {
                let current = if in_metadata {
                    metadata.as_mut()
                } else {
                    entry.as_mut()
                }
                .ok_or(Refused)?;
                if !current.keys.insert(String::from(key.text)) {
                    return Err(Refused);
                }
                let Some(value) = value else {
                    continue;
                };
                let ascii = || {
                    if value.text.is_ascii() {
                        Ok(String::from(value.text))
                    } else {
                        Err(Refused)
                    }
                };
                match (in_metadata, key.text) {
                    (true, "version") if !value.quoted => current.version = Some(ascii()?),
                    (false, "resolution") if value.quoted => current.resolution = Some(ascii()?),
                    (false, "linkType") => current.link = Some(ascii()?),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    finish(entry.take(), &mut out);
    match metadata {
        Some(Entry {
            version: Some(version),
            ..
        }) if version == "8" => Ok(out),
        _ => Err(Refused),
    }
}

// ------------------------------------------------------------------ npm ---

/// npm's lockfile (`package-lock.json`, `npm-shrinkwrap.json`), through
/// `boneli-json` (which refuses a byte order mark and a duplicate key):
/// `lockfileVersion` 2 or 3; each `packages` key whose last component
/// after a `node_modules` component is a package name installs that name
/// (a key with no `node_modules` component is a workspace folder, the
/// empty key the root); for version 2 also every key of the legacy
/// `dependencies` tree npm 6 reads, nested ones included. A key that names
/// no package, or a version 3 file with the legacy tree, is refused.
fn npm(bytes: &[u8]) -> Result<Lockfile, Refused> {
    let root = json(bytes)?;
    let version = root
        .get("lockfileVersion")
        .and_then(Value::as_number)
        .and_then(|n| n.as_u64());
    if !matches!(version, Some(2 | 3)) {
        return Err(Refused);
    }
    let packages = root
        .get("packages")
        .and_then(Value::as_object)
        .ok_or(Refused)?;
    let mut out = Lockfile::default();
    for (key, value) in packages.iter() {
        let components: Vec<&str> = key.split('/').collect();
        let Some(at) = components.iter().rposition(|c| *c == "node_modules") else {
            continue;
        };
        let name = components[at + 1..].join("/");
        if !package_name(&name) {
            return Err(Refused);
        }
        out.add(&name, npm_entry(&name, value));
    }
    match (version, root.get("dependencies")) {
        (Some(2), Some(tree)) => legacy(tree, &mut out)?,
        (Some(3), Some(_)) => return Err(Refused),
        _ => {}
    }
    Ok(out)
}

/// What an npm `packages` entry installs `name` as: a workspace link for
/// `link: true` with a `resolved` path; a registry copy for a plain
/// `version`, an `https://` `resolved` and an `integrity`, not `inBundle`
/// and not an alias (a `name` other than `name`); else anything.
fn npm_entry(name: &str, value: &Value) -> Resolution {
    let field = |key: &str| value.get(key);
    let text = |key: &str| field(key).and_then(Value::as_str);
    if value.as_object().is_none() || field("name").is_some_and(|n| n.as_str() != Some(name)) {
        return Resolution::Other;
    }
    if let Some(link) = field("link") {
        return match (link.as_bool(), text("resolved")) {
            (Some(true), Some(path)) => Resolution::Workspace(String::from(path)),
            _ => Resolution::Other,
        };
    }
    let bundled = field("inBundle").is_some_and(|b| b.as_bool() != Some(false));
    let registry = text("version").is_some_and(registry_version)
        && text("resolved").is_some_and(|r| r.starts_with("https://"))
        && text("integrity").is_some();
    if registry && !bundled {
        Resolution::Registry
    } else {
        Resolution::Other
    }
}

/// The legacy `dependencies` tree of an npm `lockfileVersion` 2 file:
/// each key a package name, its `version` `file:<path>` a workspace link,
/// a plain version with an `https://` `resolved` and not `bundled` a
/// registry copy, anything else neither; nested `dependencies` alike.
fn legacy(tree: &Value, out: &mut Lockfile) -> Result<(), Refused> {
    let entries = tree.as_object().ok_or(Refused)?;
    for (name, entry) in entries.iter() {
        if !package_name(name) || entry.as_object().is_none() {
            return Err(Refused);
        }
        let text = |key: &str| entry.get(key).and_then(Value::as_str);
        let bundled = entry
            .get("bundled")
            .is_some_and(|b| b.as_bool() != Some(false));
        let resolution = match text("version") {
            Some(v) if v.starts_with("file:") => Resolution::Workspace(String::from(&v[5..])),
            Some(v)
                if registry_version(v)
                    && text("resolved").is_some_and(|r| r.starts_with("https://"))
                    && !bundled =>
            {
                Resolution::Registry
            }
            _ => Resolution::Other,
        };
        out.add(name, resolution);
        if let Some(nested) = entry.get("dependencies") {
            legacy(nested, out)?;
        }
    }
    Ok(())
}

/// `bytes` as one JSON object under [`MAX_LOCKFILE_BYTES`].
fn json(bytes: &[u8]) -> Result<Value, Refused> {
    let limits =
        Limits::new(MAX_LOCKFILE_BYTES, MAX_DEPTH, MAX_LOCKFILE_BYTES).map_err(|_| Refused)?;
    parse(bytes, &limits)
        .ok()
        .filter(|root| root.as_object().is_some())
        .ok_or(Refused)
}

// ------------------------------------------------------------------ bun ---

/// The package bun's `packages` key installs: the last package name of the
/// install path (`a`, `@s/a`, `a/b`, `@s/a/@t/b`); `None` for a path that
/// is no list of package names.
fn bun_installed(key: &str) -> Option<String> {
    let mut parts = key.split('/');
    let mut last = None;
    while let Some(part) = parts.next() {
        let name = if part.starts_with('@') {
            format!("{part}/{}", parts.next()?)
        } else {
            String::from(part)
        };
        if !package_name(&name) {
            return None;
        }
        last = Some(name);
    }
    last
}

/// What a bun `packages` entry installs `name` as: a workspace link for
/// `["<name>@workspace:<path>"]`, a registry copy for `["<name>@<version>",
/// <registry>, <object>, <integrity>]`, else anything (a key that holds
/// another package, `file:`, `link:`, git, a tarball, `root:`).
fn bun_entry(name: &str, value: &Value) -> Resolution {
    let Some(fields) = value.as_array() else {
        return Resolution::Other;
    };
    let Some((ident, rest)) = fields.first().and_then(Value::as_str).and_then(split_ident) else {
        return Resolution::Other;
    };
    if ident != name {
        return Resolution::Other;
    }
    if let Some(path) = rest.strip_prefix("workspace:")
        && fields.len() == 1
    {
        return Resolution::Workspace(String::from(path));
    }
    let registry = fields.len() == 4
        && fields[1].as_str().is_some()
        && fields[2].as_object().is_some()
        && fields[3].as_str().is_some()
        && registry_version(rest);
    if registry {
        Resolution::Registry
    } else {
        Resolution::Other
    }
}

/// bun's text lockfile `bun.lock`: comments and trailing commas removed
/// ([`strip_jsonc`]), then `boneli-json`; its top-level keys exactly
/// `lockfileVersion` (1), `workspaces` and `packages` (any other, such as
/// `overrides`, `patchedDependencies`, `trustedDependencies`, `catalog` or
/// `configVersion`, is refused); each `packages` key an install path.
fn bun_text(bytes: &[u8]) -> Result<Lockfile, Refused> {
    let root = json(&strip_jsonc(bytes).ok_or(Refused)?)?;
    let object = root.as_object().ok_or(Refused)?;
    let keys: BTreeSet<&str> = object.keys().collect();
    let want: BTreeSet<&str> = ["lockfileVersion", "workspaces", "packages"].into();
    let version = root
        .get("lockfileVersion")
        .and_then(Value::as_number)
        .and_then(|n| n.as_u64());
    if keys != want || version != Some(1) {
        return Err(Refused);
    }
    let packages = root
        .get("packages")
        .and_then(Value::as_object)
        .ok_or(Refused)?;
    let mut out = Lockfile::default();
    for (key, value) in packages.iter() {
        let name = bun_installed(key).ok_or(Refused)?;
        out.add(&name, bun_entry(&name, value));
    }
    Ok(out)
}

// ------------------------------------------------------------- Settings ---

/// What a `.yarnrc.yml` sets that can change what an install links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Yarnrc {
    /// It sets `plugins`.
    pub(crate) plugins: bool,
    /// It sets `packageExtensions`.
    pub(crate) package_extensions: bool,
    /// Its `nodeLinker`, unquoted; empty when the key has no value on its
    /// line.
    pub(crate) node_linker: Option<String>,
}

impl Yarnrc {
    /// Whether an install under it links what its lockfile says into
    /// `node_modules`, as the probe models: no plugin, no package
    /// extension, no linker other than `node-modules`.
    pub(crate) fn modelled(&self) -> bool {
        !self.plugins
            && !self.package_extensions
            && self
                .node_linker
                .as_deref()
                .is_none_or(|linker| linker == "node-modules")
    }
}

/// A `.yarnrc.yml`'s top level, by a strict reader: UTF-8 with no byte
/// order mark or carriage return; a top-level line is a comment, blank, or
/// `<key>:` / `<key>: <value>` with a plain ASCII key (letters, digits,
/// `_`, `-`, `.`); a value that starts with `[` or `{` must close on its
/// line; deeper lines (a blank first) only under a key with no value, and
/// skipped; no duplicate top-level key; a line starting with a tab is
/// refused.
pub(crate) fn yarnrc(bytes: &[u8]) -> Result<Yarnrc, Refused> {
    let text = core::str::from_utf8(bytes).map_err(|_| Refused)?;
    if text.starts_with('\u{feff}') || text.contains('\r') {
        return Err(Refused);
    }
    let mut out = Yarnrc::default();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut open = false;
    for line in text.split('\n') {
        let body = line.trim_start_matches(' ');
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') {
            if !open {
                return Err(Refused);
            }
            continue;
        }
        let (key, rest) = line.split_once(':').ok_or(Refused)?;
        let key_ok = !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
        if !key_ok || !seen.insert(key) {
            return Err(Refused);
        }
        let value = match rest {
            "" => None,
            _ => {
                let value = rest.strip_prefix(' ').ok_or(Refused)?;
                let closes =
                    |open: char, close: char| !value.starts_with(open) || value.ends_with(close);
                if value.is_empty()
                    || value.starts_with(' ')
                    || !closes('[', ']')
                    || !closes('{', '}')
                {
                    return Err(Refused);
                }
                Some(value)
            }
        };
        open = value.is_none();
        match key {
            "plugins" => out.plugins = true,
            "packageExtensions" => out.package_extensions = true,
            "nodeLinker" => {
                let value = value.unwrap_or_default();
                let unquoted = ['"', '\'']
                    .iter()
                    .find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q))
                    .unwrap_or(value);
                out.node_linker = Some(String::from(unquoted));
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Whether an `.npmrc` (INI lines) names a pnpm hook file: a key that,
/// with its quotes and a `[]` end removed, lowercased and with `_` read as
/// `-`, is `pnpmfile` or `global-pnpmfile`. Comment lines (`;`, `#`) and
/// blank ones are skipped.
pub(crate) fn npmrc_names_a_pnpmfile(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.split(['\n', '\r']).any(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) {
            return false;
        }
        let key = line.split_once('=').map_or(line, |(key, _)| key).trim();
        let key = key.trim_matches(['"', '\'']);
        let key = key.strip_suffix("[]").unwrap_or(key);
        let key = key.to_ascii_lowercase().replace('_', "-");
        key == "pnpmfile" || key == "global-pnpmfile"
    })
}

// ---------------------------------------------------- Workspace members ---

/// Whether the workspace pattern `pattern` matches the folder `relative`
/// (relative to the manifest's folder): `Some` only for a pattern of
/// literal segments and whole-segment `*`, which matches one segment not
/// starting with `.`; `None` for any other syntax (`**`, `?`, `[`, `{`,
/// `!`, a `*` inside a segment, a `\`, an empty, `.` or `..` segment, so a
/// leading `./` or a trailing `/`), which the probe cannot tell.
fn pattern_matches(pattern: &str, relative: &str) -> Option<bool> {
    let segments: Vec<&str> = pattern.split('/').collect();
    let literal = |s: &str| {
        !matches!(s, "" | "." | "..") && !s.contains(['*', '?', '[', ']', '{', '}', '!', '\\'])
    };
    if !segments.iter().all(|s| *s == "*" || literal(s)) {
        return None;
    }
    let parts: Vec<&str> = relative.split('/').collect();
    Some(
        parts.len() == segments.len()
            && segments.iter().zip(&parts).all(|(s, p)| {
                if *s == "*" {
                    !p.starts_with('.')
                } else {
                    s == p
                }
            }),
    )
}

/// Whether the folder `folder` is a workspace member, so that bun installs
/// it from its workspace root and never reads a lockfile of its own
/// (decision 2 of #382), as bun 1.3.14 and 1.1.45 walk (review run 1 of
/// PR #387, ADR-107 D1 and Record): it holds a tracked `package.json`;
/// the first manifest strictly above it that has a `workspaces` key,
/// whatever its value, decides alone. Its patterns must be ones the probe
/// can all tell ([`pattern_matches`]), one of them must match the folder,
/// every pattern of literal segments only must name a folder that holds a
/// tracked `package.json` (bun gives the root up when it is missing; review
/// run 2 of PR #387), and every folder they match that holds a tracked
/// `package.json` must have a readable manifest with a non-empty string
/// `name` (bun gives the root up otherwise). A manifest the probe did not
/// read whole, on the way up or among the matched ones, and a
/// `package.json` the tree holds as a link, a gitlink or an uncitable path
/// there (bun follows a link, the probe does not), make the answer no.
pub(crate) fn workspace_member(manifests: &[Manifest], tree: &TreeFiles, folder: &str) -> bool {
    let manifest_file = |dir: &str| {
        if dir.is_empty() {
            String::from("package.json")
        } else {
            format!("{dir}/package.json")
        }
    };
    let tracked = |path: &str| tree.files.iter().any(|f| f.as_str() == path);
    let other = |path: &str| tree.others.iter().any(|o| o.as_bytes() == path.as_bytes());
    let manifest_at = |dir: &str| manifests.iter().find(|m| m.folder == dir);
    if folder.is_empty() || !tracked(&manifest_file(folder)) {
        return false;
    }
    let mut above = folder;
    let root = loop {
        if above.is_empty() {
            return false;
        }
        above = above.rsplit_once('/').map_or("", |(parent, _)| parent);
        if other(&manifest_file(above)) {
            return false;
        }
        match manifest_at(above) {
            Some(m) if !m.readable => return false,
            Some(m) if m.has_workspaces => break m,
            Some(_) => {}
            None if tracked(&manifest_file(above)) => return false,
            None => {}
        }
    };
    let below = |dir: &str| -> Option<String> {
        if root.folder.is_empty() {
            Some(String::from(dir))
        } else {
            dir.strip_prefix(root.folder.as_str())
                .and_then(|r| r.strip_prefix('/'))
                .map(String::from)
        }
    };
    let Some(patterns) = &root.workspaces else {
        return false;
    };
    let Some(relative) = below(folder) else {
        return false;
    };
    let matched = |relative: &str| -> Option<bool> {
        let told: Option<Vec<bool>> = patterns
            .iter()
            .map(|p| pattern_matches(p, relative))
            .collect();
        told.map(|all| all.contains(&true))
    };
    if matched(&relative) != Some(true) {
        return false;
    }
    // Every pattern is told here. One of literal segments only names one
    // folder, which must hold a tracked `package.json`; under `*` a
    // missing or empty folder matches nothing and bun keeps the root.
    let literal_without_manifest = patterns.iter().any(|p| {
        if p.split('/').any(|s| s == "*") {
            return false;
        }
        let dir = if root.folder.is_empty() {
            p.clone()
        } else {
            format!("{}/{p}", root.folder)
        };
        !tracked(&manifest_file(&dir))
    });
    if literal_without_manifest {
        return false;
    }
    let linked_member = tree.others.iter().any(|o| {
        let path = String::from_utf8_lossy(o.as_bytes());
        path.strip_suffix("/package.json")
            .and_then(below)
            .is_some_and(|r| matched(&r) != Some(false))
    });
    if linked_member {
        return false;
    }
    tree.files.iter().all(|path| {
        let Some(dir) = path.as_str().strip_suffix("/package.json") else {
            return true;
        };
        match below(dir).map(|r| matched(&r)) {
            None | Some(Some(false)) => true,
            Some(None) => false,
            Some(Some(true)) => manifest_at(dir)
                .is_some_and(|m| m.readable && m.name.as_deref().is_some_and(|n| !n.is_empty())),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Resolution::{Other, Registry, Workspace};
    use boneli_app::RelativePath;

    fn ws(path: &str) -> Resolution {
        Workspace(String::from(path))
    }

    /// The head of every Yarn fixture.
    const HEAD: &str = "# This file is generated by running \"yarn install\" inside your project.\n\
                        # Manual changes might be lost - proceed with caution!\n\n\
                        __metadata:\n  version: 8\n  cacheKey: 10\n";

    fn yarn(body: &str) -> Result<Lockfile, Refused> {
        lockfile("yarn.lock", format!("{HEAD}{body}").as_bytes())
    }

    fn entry(key: &str, resolution: &str, link: &str) -> String {
        format!(
            "\n\"{key}\":\n  version: 1.0.0\n  resolution: \"{resolution}\"\n  dependencies:\n    \
             \"@babel/core\": \"npm:^7.0.0\"\n  peerDependenciesMeta:\n    graphql:\n      \
             optional: true\n  checksum: 10/abc\n  languageName: node\n  linkType: {link}\n"
        )
    }

    /// Registry copies, workspace links and every other resolution of a
    /// Yarn berry entry, for the name its key installs.
    #[test]
    fn yarn_berry_entries_table() {
        for (key, resolution, link, name, want) in [
            ("n@npm:^1", "n@npm:1.2.3", "hard", "n", vec![Registry]),
            (
                "expo@npm:55.0.0-canary-20251230-fc48ddc",
                "expo@npm:55.0.0-canary-20251230-fc48ddc",
                "hard",
                "expo",
                vec![Registry],
            ),
            (
                "@s/n@npm:^1",
                "@s/n@npm:1.0.0",
                "hard",
                "@s/n",
                vec![Registry],
            ),
            (
                "n@npm:^1",
                "n@portal:vendor/n::locator=a%40workspace%3A.",
                "soft",
                "n",
                vec![Other],
            ),
            (
                "n@npm:^1",
                "n@link:vendor/n::locator=a%40workspace%3A.",
                "soft",
                "n",
                vec![Other],
            ),
            (
                "n@npm:^1",
                "n@file:vendor/n#vendor/n::hash=0a",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "n@patch:n@npm%3A1.0.0#~/.yarn/patches/n.patch",
                "n@patch:n@npm%3A1.0.0#~/.yarn/patches/n.patch::version=1.0.0&hash=0a",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "n@exec:./gen.js",
                "n@exec:./gen.js#./gen.js::hash=0a",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "n@https://x.invalid/n.tgz",
                "n@https://x.invalid/n.tgz",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "n@git+https://x.invalid/n.git",
                "n@git+https://x.invalid/n.git#commit=abc",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "n@workspace:pkgs/n",
                "n@workspace:pkgs/n",
                "soft",
                "n",
                vec![ws("pkgs/n")],
            ),
            ("n@workspace:.", "n@workspace:.", "soft", "n", vec![ws(".")]),
            (
                "n@workspace:pkgs/n",
                "n@workspace:pkgs/n",
                "hard",
                "n",
                vec![Other],
            ),
            ("n@npm:^1", "n@npm:1.2.3", "soft", "n", vec![Other]),
            ("n@npm:^1", "n@npm:^1.2.3", "hard", "n", vec![Other]),
            ("n@npm:^1", "n@npm:latest", "hard", "n", vec![Other]),
            // An alias holds another package: no registry copy of `n`.
            (
                "n@npm:other@^1",
                "other@npm:1.0.0",
                "hard",
                "n",
                vec![Other],
            ),
            ("n@npm:other@^1", "other@npm:1.0.0", "hard", "other", vec![]),
            // Every descriptor of a key, scoped idents split at their
            // second `@`, and look-alike names that are not the name.
            ("x@npm:1, n@npm:2", "x@npm:1.0.0", "hard", "n", vec![Other]),
            // Yarn 4 splits a key at `/ *, */` (review run 1 of PR #387):
            // a comma with any spaces around it, or none.
            ("x@npm:1,n@npm:2", "x@npm:1.0.0", "hard", "n", vec![Other]),
            ("x@npm:1 , n@npm:2", "x@npm:1.0.0", "hard", "n", vec![Other]),
            (
                "x@npm:1,   n@npm:2",
                "x@npm:1.0.0",
                "hard",
                "n",
                vec![Other],
            ),
            (
                "@s/n@npm:^1  ,@s/n@npm:^1.1",
                "@s/n@npm:1.1.0",
                "hard",
                "@s/n",
                vec![Registry],
            ),
            (
                "@s/n@npm:^1, @s/n@npm:^1.1",
                "@s/n@npm:1.1.0",
                "hard",
                "@s/n",
                vec![Registry],
            ),
            (
                "expo-font@npm:^1",
                "expo-font@npm:1.0.0",
                "hard",
                "expo",
                vec![],
            ),
            (
                "babel-preset-expo@npm:^1",
                "babel-preset-expo@npm:1.0.0",
                "hard",
                "expo",
                vec![],
            ),
            (
                "@expo/cli@npm:^1",
                "@expo/cli@npm:1.0.0",
                "hard",
                "expo",
                vec![],
            ),
            // A zero-width character gives another name, byte for byte
            // (its resolution must be ASCII, so it names `expo`).
            (
                "ex\u{200b}po@npm:^1",
                "expo@npm:1.0.0",
                "hard",
                "expo",
                vec![],
            ),
            (
                "ex\u{200b}po@npm:^1",
                "expo@npm:1.0.0",
                "hard",
                "ex\u{200b}po",
                vec![Other],
            ),
        ] {
            let got = yarn(&entry(key, resolution, link)).expect("read");
            assert_eq!(
                got.entries(name),
                want.as_slice(),
                "{key} {resolution} {link} {name}"
            );
        }
        // Two entries of one name, one of them a link.
        let got = yarn(&format!(
            "{}{}",
            entry("n@npm:^1", "n@npm:1.0.0", "hard"),
            entry("n@npm:^2", "n@portal:x::locator=a%40workspace%3A.", "soft")
        ))
        .expect("read");
        assert_eq!(got.entries("n"), [Registry, Other]);
        // A missing `linkType` or `resolution` is no copy of anything.
        let no_link = "\n\"n@npm:^1\":\n  version: 1.0.0\n  resolution: \"n@npm:1.0.0\"\n";
        assert_eq!(yarn(no_link).expect("read").entries("n"), [Other]);
        let no_resolution = "\n\"n@npm:^1\":\n  version: 1.0.0\n  linkType: hard\n";
        assert_eq!(yarn(no_resolution).expect("read").entries("n"), [Other]);
        let plain_resolution = "\n\"n@npm:^1\":\n  resolution: n@npm:1.0.0\n  linkType: hard\n";
        assert_eq!(yarn(plain_resolution).expect("read").entries("n"), [Other]);
        // Head and tail: the entry first, the entry last with no final
        // line feed, the metadata alone (no entry, so `n` is absent).
        let first = format!(
            "__metadata:\n  version: 8\n{}",
            entry("n@npm:^1", "n@npm:1.0.0", "hard")
        );
        assert_eq!(
            lockfile("yarn.lock", first.as_bytes())
                .expect("read")
                .entries("n"),
            [Registry]
        );
        let last = entry("n@npm:^1", "n@npm:1.0.0", "hard");
        let last = last.trim_end_matches('\n');
        assert_eq!(yarn(last).expect("read").entries("n"), [Registry]);
        assert_eq!(yarn("").expect("read").entries("n"), []);
        assert_eq!(lockfile("yarn.lock", b""), Err(Refused));
        // A non-ASCII comment line is skipped.
        let commented = format!("# Ünïcode\n{}", entry("n@npm:^1", "n@npm:1.0.0", "hard"));
        assert_eq!(yarn(&commented).expect("read").entries("n"), [Registry]);
    }

    /// Every shape the Yarn reader refuses.
    #[test]
    fn yarn_berry_refusals_table() {
        let ok = entry("n@npm:^1", "n@npm:1.0.0", "hard");
        assert!(yarn(&ok).is_ok());
        let refused = [
            ("a carriage return", ok.replace('\n', "\r\n")),
            ("a tab", ok.replace("  linkType", "\tlinkType")),
            (
                "a backslash in a key",
                ok.replace("\"n@npm:^1\"", "\"n\\@npm:^1\""),
            ),
            (
                "an unclosed quote",
                ok.replace("\"n@npm:^1\":", "\"n@npm:^1:"),
            ),
            (
                "a flow sequence",
                ok.replace("languageName: node", "languageName: [node]"),
            ),
            (
                "a flow mapping",
                ok.replace("languageName: node", "languageName: {a: b}"),
            ),
            (
                "a block scalar",
                ok.replace("languageName: node", "languageName: |"),
            ),
            (
                "a folded scalar",
                ok.replace("languageName: node", "languageName: >"),
            ),
            (
                "an anchor",
                ok.replace("languageName: node", "languageName: &a node"),
            ),
            (
                "an alias",
                ok.replace("languageName: node", "languageName: *a"),
            ),
            (
                "a tag",
                ok.replace("languageName: node", "languageName: !!str node"),
            ),
            (
                "a list item",
                ok.replace("languageName: node", "languageName: - node"),
            ),
            ("a document marker", format!("---\n{ok}")),
            (
                "a plain top-level key",
                ok.replace("\"n@npm:^1\":", "n@npm:^1:"),
            ),
            ("a duplicate top-level key", format!("{ok}{ok}")),
            // Yarn keeps the last entry of a descriptor two keys hold
            // (review run 1 of PR #387); the reader refuses the file.
            (
                "a descriptor in two keys",
                format!("{ok}{}", entry("x@npm:^1, n@npm:^1", "n@npm:1.0.0", "hard")),
            ),
            (
                "a descriptor in two keys after Yarn's split",
                format!(
                    "{ok}{}",
                    entry(
                        "x@npm:^1,n@npm:^1",
                        "n@portal:v::locator=a%40workspace%3A.",
                        "soft"
                    )
                ),
            ),
            (
                "a descriptor twice in one key",
                entry("n@npm:^1, n@npm:^1", "n@npm:1.0.0", "hard"),
            ),
            (
                "a duplicate resolution",
                ok.replace("  linkType", "  resolution: \"n@npm:2.0.0\"\n  linkType"),
            ),
            ("indentation 3", ok.replace("  linkType", "   linkType")),
            (
                "a jump from 2 to 6",
                ok.replace("    \"@babel/core\"", "      \"@babel/core\""),
            ),
            (
                "deeper after a value",
                ok.replace("  linkType: hard", "  linkType: hard\n    x: y"),
            ),
            (
                "a plain value holding ' #'",
                ok.replace("languageName: node", "languageName: node #x"),
            ),
            (
                "a plain value holding ': '",
                ok.replace("languageName: node", "languageName: a: b"),
            ),
            (
                "text after a quoted value",
                ok.replace("1.0.0\"\n  dep", "1.0.0\" x\n  dep"),
            ),
            (
                "a value at the top level",
                ok.replace("\"n@npm:^1\":", "\"n@npm:^1\": x"),
            ),
            (
                "an NBSP before a key",
                ok.replace("  linkType", "\u{a0} linkType"),
            ),
            (
                "no colon",
                ok.replace("languageName: node", "languageName node"),
            ),
            (
                "a descriptor with no range",
                ok.replace("\"n@npm:^1\"", "\"n\""),
            ),
            (
                "a non-ASCII resolution",
                ok.replace("n@npm:1.0.0", "n@npm:1.0.0\u{e9}"),
            ),
        ];
        for (name, text) in refused {
            assert_eq!(yarn(&text), Err(Refused), "{name}");
        }
        for (name, head) in [
            ("no metadata", ""),
            ("version 6", "__metadata:\n  version: 6\n"),
            ("version 9", "__metadata:\n  version: 9\n"),
            ("a quoted version", "__metadata:\n  version: \"8\"\n"),
            ("a byte order mark", "\u{feff}__metadata:\n  version: 8\n"),
            ("Yarn classic", "# yarn lockfile v1\n\n"),
        ] {
            assert_eq!(
                lockfile("yarn.lock", format!("{head}{ok}").as_bytes()),
                Err(Refused),
                "{name}"
            );
        }
        assert_eq!(lockfile("yarn.lock", &[0xff, b'\n']), Err(Refused));
    }

    fn npm_text(version: u8, packages: &str, legacy: &str) -> String {
        format!(
            r#"{{"name": "r", "lockfileVersion": {version}, "requires": true, "packages": {{"": {{"name": "r"}}{packages}}}{legacy}}}"#
        )
    }

    fn npm_read(version: u8, packages: &str, legacy: &str) -> Result<Lockfile, Refused> {
        lockfile(
            "package-lock.json",
            npm_text(version, packages, legacy).as_bytes(),
        )
    }

    /// npm's `packages` entries and the legacy tree of version 2.
    #[test]
    fn npm_lockfile_table() {
        const REG: &str = r#"{"version": "1.0.0", "resolved": "https://registry.npmjs.org/n/-/n-1.0.0.tgz", "integrity": "sha512-A"}"#;
        for (key, value, name, want) in [
            ("node_modules/n", REG, "n", vec![Registry]),
            ("node_modules/a/node_modules/n", REG, "n", vec![Registry]),
            ("pkgs/x/node_modules/n", REG, "n", vec![Registry]),
            ("node_modules/@s/n", REG, "@s/n", vec![Registry]),
            (
                "node_modules/n",
                r#"{"resolved": "pkgs/n", "link": true}"#,
                "n",
                vec![ws("pkgs/n")],
            ),
            (
                "node_modules/n",
                r#"{"resolved": "pkgs/n", "link": false}"#,
                "n",
                vec![Other],
            ),
            ("node_modules/n", r#"{"link": true}"#, "n", vec![Other]),
            (
                "node_modules/n",
                r#"{"version": "1.0.0", "resolved": "file:vendor/n", "integrity": "sha512-A"}"#,
                "n",
                vec![Other],
            ),
            (
                "node_modules/n",
                r#"{"version": "1.0.0", "resolved": "git+ssh://git@x.invalid/n.git#abc"}"#,
                "n",
                vec![Other],
            ),
            (
                "node_modules/n",
                r#"{"version": "1.0.0"}"#,
                "n",
                vec![Other],
            ),
            (
                "node_modules/n",
                r#"{"version": "1.0.0", "resolved": "https://registry.npmjs.org/n/-/n-1.0.0.tgz"}"#,
                "n",
                vec![Other],
            ),
            (
                "node_modules/n",
                r#"{"version": "1.0.0", "resolved": "https://r.invalid/n.tgz", "integrity": "sha512-A", "inBundle": true}"#,
                "n",
                vec![Other],
            ),
            (
                "node_modules/n",
                r#"{"name": "other", "version": "1.0.0", "resolved": "https://r.invalid/o.tgz", "integrity": "sha512-A"}"#,
                "n",
                vec![Other],
            ),
            ("node_modules/n", "1", "n", vec![Other]),
            // A workspace folder's key is no install path.
            (
                "pkgs/n",
                r#"{"name": "n", "version": "1.0.0"}"#,
                "n",
                vec![],
            ),
            ("node_modules/expo-font", REG, "expo", vec![]),
        ] {
            let got = npm_read(3, &format!(r#", "{key}": {value}"#), "").expect("read");
            assert_eq!(got.entries(name), want.as_slice(), "{key} {value}");
        }
        // Version 2's legacy tree, nested entries included.
        let legacy = r#", "dependencies": {"a": {"version": "1.0.0", "resolved": "https://r.invalid/a.tgz", "dependencies": {"n": {"version": "file:vendor/n"}}}, "m": {"version": "npm:other@1.0.0"}}"#;
        let got = npm_read(2, "", legacy).expect("read");
        assert_eq!(got.entries("a"), [Registry]);
        assert_eq!(got.entries("n"), [ws("vendor/n")]);
        assert_eq!(got.entries("m"), [Other]);
        let bundled = r#", "dependencies": {"a": {"version": "1.0.0", "resolved": "https://r.invalid/a.tgz", "bundled": true}}"#;
        assert_eq!(
            npm_read(2, "", bundled).expect("read").entries("a"),
            [Other]
        );
        for (name, text) in [
            ("version 1", npm_text(1, "", "")),
            ("no version", String::from(r#"{"packages": {}}"#)),
            ("no packages", String::from(r#"{"lockfileVersion": 3}"#)),
            (
                "version 3 with a legacy tree",
                npm_text(3, "", r#", "dependencies": {}"#),
            ),
            (
                "a duplicate key",
                npm_text(3, r#", "node_modules/n": {}, "node_modules/n": {}"#, ""),
            ),
            (
                "a byte order mark",
                format!("\u{feff}{}", npm_text(3, "", "")),
            ),
            (
                "a key naming no package",
                npm_text(3, r#", "node_modules/@s": {}"#, ""),
            ),
            (
                "a key ending in node_modules",
                npm_text(3, r#", "a/node_modules": {}"#, ""),
            ),
            (
                "a legacy entry that is no object",
                npm_text(2, "", r#", "dependencies": {"a": 1}"#),
            ),
            ("not an object", String::from("[]")),
        ] {
            assert_eq!(
                lockfile("npm-shrinkwrap.json", text.as_bytes()),
                Err(Refused),
                "{name}"
            );
        }
    }

    fn bun_read(packages: &str) -> Result<Lockfile, Refused> {
        let text = format!(
            "{{\n  // bun's text lockfile\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{\"\": {{\"name\": \"r\"}}}},\n  \"packages\": {{{packages}}},\n}}\n"
        );
        lockfile("bun.lock", text.as_bytes())
    }

    /// bun's `packages` entries.
    #[test]
    fn bun_lockfile_table() {
        for (key, value, name, want) in [
            (
                "expo",
                r#"["expo@55.0.0-canary-20251230-fc48ddc", "", {}, "sha512-A"]"#,
                "expo",
                vec![Registry],
            ),
            (
                "n",
                r#"["n@1.0.0", "https://r.invalid/", {"bin": {}}, "sha512-A"]"#,
                "n",
                vec![Registry],
            ),
            ("n", r#"["n@workspace:pkgs/n"]"#, "n", vec![ws("pkgs/n")]),
            ("n", r#"["n@workspace:pkgs/n", {}]"#, "n", vec![Other]),
            ("n", r#"["n@file:vendor/n", {}]"#, "n", vec![Other]),
            ("n", r#"["n@link:n"]"#, "n", vec![Other]),
            (
                "n",
                r#"["n@github:o/n#abc", {}, "o-n-abc"]"#,
                "n",
                vec![Other],
            ),
            (
                "n",
                r#"["n@git+https://x.invalid/n.git#abc", {}, "abc"]"#,
                "n",
                vec![Other],
            ),
            (
                "n",
                r#"["n@https://x.invalid/n-1.0.0.tgz", {}]"#,
                "n",
                vec![Other],
            ),
            ("n", r#"["n@root:", {}]"#, "n", vec![Other]),
            (
                "n",
                r#"["other@1.0.0", "", {}, "sha512-A"]"#,
                "n",
                vec![Other],
            ),
            ("n", r#"["n@1.0.0", "", {}]"#, "n", vec![Other]),
            ("n", r#"["n@^1.0.0", "", {}, "sha512-A"]"#, "n", vec![Other]),
            ("n", r#""n@1.0.0""#, "n", vec![Other]),
            (
                "a/n",
                r#"["n@1.0.0", "", {}, "sha512-A"]"#,
                "n",
                vec![Registry],
            ),
            (
                "@s/a/@t/n",
                r#"["@t/n@1.0.0", "", {}, "sha512-A"]"#,
                "@t/n",
                vec![Registry],
            ),
            (
                "\\u0065xpo",
                r#"["expo@1.0.0", "", {}, "sha512-A"]"#,
                "expo",
                vec![Registry],
            ),
            (
                "expo-font",
                r#"["expo-font@1.0.0", "", {}, "sha512-A"]"#,
                "expo",
                vec![],
            ),
        ] {
            let got = bun_read(&format!("\"{key}\": {value},")).expect("read");
            assert_eq!(got.entries(name), want.as_slice(), "{key} {value}");
        }
        for key in [
            "overrides",
            "patchedDependencies",
            "trustedDependencies",
            "catalog",
            "configVersion",
        ] {
            let text = format!(
                r#"{{"lockfileVersion": 1, "workspaces": {{}}, "packages": {{}}, "{key}": {{}}}}"#
            );
            assert_eq!(lockfile("bun.lock", text.as_bytes()), Err(Refused), "{key}");
        }
        for (name, text) in [
            (
                "version 0",
                r#"{"lockfileVersion": 0, "workspaces": {}, "packages": {}}"#,
            ),
            (
                "version 2",
                r#"{"lockfileVersion": 2, "workspaces": {}, "packages": {}}"#,
            ),
            ("no workspaces", r#"{"lockfileVersion": 1, "packages": {}}"#),
            (
                "a key naming no package",
                r#"{"lockfileVersion": 1, "workspaces": {}, "packages": {"@s": []}}"#,
            ),
            ("an unclosed comment", r#"{"lockfileVersion": 1 /*"#),
            (
                "a byte order mark",
                "\u{feff}{\"lockfileVersion\": 1, \"workspaces\": {}, \"packages\": {}}",
            ),
        ] {
            assert_eq!(
                lockfile("bun.lock", text.as_bytes()),
                Err(Refused),
                "{name}"
            );
        }
    }

    /// The formats the probe does not read, and the size bound.
    #[test]
    fn unread_formats_table() {
        for name in [
            "pnpm-lock.yaml",
            "bun.lockb",
            "Yarn.lock",
            "yarn.lock.bak",
            "lock",
        ] {
            assert_eq!(
                lockfile(name, b"lockfileVersion: '9.0'\n"),
                Err(Refused),
                "{name}"
            );
        }
        let at = format!("{HEAD}{}", "#".repeat(MAX_LOCKFILE_BYTES - HEAD.len()));
        assert_eq!(at.len(), MAX_LOCKFILE_BYTES);
        assert!(lockfile("yarn.lock", at.as_bytes()).is_ok());
        let over = format!("{at}#");
        assert_eq!(lockfile("yarn.lock", over.as_bytes()), Err(Refused));
    }

    /// The `.yarnrc.yml` reader and what the probe models of it.
    #[test]
    fn yarnrc_table() {
        let modelled = |text: &str| yarnrc(text.as_bytes()).map(|y| y.modelled());
        for (text, want) in [
            ("nodeLinker: node-modules\n", Ok(true)),
            ("nodeLinker: \"node-modules\"\n", Ok(true)),
            ("nodeLinker: 'node-modules'\n", Ok(true)),
            (
                "compressionLevel: mixed\n\nenableGlobalCache: false\n\nnodeLinker: node-modules\n\n\
                 npmAuditIgnoreAdvisories:\n  - 1102341\n  # why\n\nyarnPath: .yarn/releases/yarn-4.12.0.cjs\n",
                Ok(true),
            ),
            (
                "enableScripts: false\nnpmScopes: {a: {npmRegistryServer: x}}\n",
                Ok(true),
            ),
            ("plugins:\n  - path: .yarn/plugins/x.cjs\n", Ok(false)),
            ("plugins: []\n", Ok(false)),
            (
                "packageExtensions:\n  \"a@*\":\n    dependencies:\n      b: \"portal:./b\"\n",
                Ok(false),
            ),
            ("nodeLinker: pnp\n", Ok(false)),
            ("nodeLinker: pnpm\n", Ok(false)),
            ("nodeLinker: ${LINKER}\n", Ok(false)),
            ("nodeLinker:\n  node-modules\n", Ok(false)),
            ("nodeLinker: node-modules # c\n", Ok(false)),
            ("- x\n", Err(Refused)),
            ("\"nodeLinker\": pnp\n", Err(Refused)),
            ("nodeLinker : pnp\n", Err(Refused)),
            ("npmScopes: [a,\n  b]\n", Err(Refused)),
            ("npmScopes: {a: 1\n", Err(Refused)),
            ("nodeLinker: node-modules\nnodeLinker: pnp\n", Err(Refused)),
            ("nodeLinker: node-modules\n  pnp\n", Err(Refused)),
            ("nodeLinker:node-modules\n", Err(Refused)),
            ("\tnodeLinker: pnp\n", Err(Refused)),
            ("nodeLinker: node-modules\r\n", Err(Refused)),
            ("\u{feff}nodeLinker: node-modules\n", Err(Refused)),
            ("? nodeLinker\n: pnp\n", Err(Refused)),
            ("{nodeLinker: pnp}\n", Err(Refused)),
        ] {
            assert_eq!(modelled(text), want, "{text:?}");
        }
        let got = yarnrc(b"nodeLinker: node-modules\n").expect("read");
        assert_eq!(got.node_linker.as_deref(), Some("node-modules"));
        assert_eq!(
            yarnrc(b"enableGlobalCache: false\n")
                .expect("read")
                .node_linker,
            None
        );
    }

    /// The `.npmrc` keys that name a pnpm hook file.
    #[test]
    fn npmrc_table() {
        for (text, want) in [
            ("pnpmfile=x.cjs\n", true),
            ("global-pnpmfile = x.cjs\n", true),
            ("PNPMFILE=x\n", true),
            ("global_pnpmfile=x\n", true),
            ("  pnpmfile = x\r\n", true),
            ("\"pnpmfile\"=x\n", true),
            ("pnpmfile[]=x\n", true),
            ("pnpmfile\n", true),
            ("engine-strict=true\n", false),
            ("; pnpmfile=x\n# pnpmfile=x\n", false),
            ("pnpmfiles=x\n", false),
            ("", false),
        ] {
            assert_eq!(npmrc_names_a_pnpmfile(text.as_bytes()), want, "{text:?}");
        }
    }

    /// The workspace patterns the probe can tell, and what they match.
    #[test]
    fn workspace_pattern_table() {
        for (pattern, folder, want) in [
            ("pkgs/*", "pkgs/a", Some(true)),
            ("pkgs/*", "pkgs", Some(false)),
            ("pkgs/*", "pkgs/a/b", Some(false)),
            ("pkgs/*", "pkgs/.a", Some(false)),
            ("pkgs/a", "pkgs/a", Some(true)),
            ("pkgs/a", "pkgs/b", Some(false)),
            ("*/x", "a/x", Some(true)),
            ("**", "pkgs/a", None),
            ("pkgs/**", "pkgs/a", None),
            ("pkgs/a*", "pkgs/a", None),
            ("pkgs/{a,b}", "pkgs/a", None),
            ("!pkgs/a", "pkgs/a", None),
            ("./pkgs/*", "pkgs/a", None),
            ("pkgs/*/", "pkgs/a", None),
            ("pkgs/?", "pkgs/a", None),
            ("pkgs/[a]", "pkgs/a", None),
            ("pkgs\\a", "pkgs/a", None),
            ("pkgs/../a", "a", None),
            ("", "a", None),
        ] {
            assert_eq!(pattern_matches(pattern, folder), want, "{pattern} {folder}");
        }
    }

    fn tree_of(paths: &[&str]) -> TreeFiles {
        TreeFiles {
            files: paths
                .iter()
                .map(|p| RelativePath::parse(p).expect("path"))
                .collect(),
            others: Vec::new(),
            links: Vec::new(),
        }
    }

    /// A manifest with a `workspaces` key: `patterns` as the probe reads
    /// them, `None` for a value it does not (an object without `packages`).
    fn root_with(folder: &str, patterns: Option<&[&str]>, readable: bool) -> Manifest {
        Manifest {
            folder: String::from(folder),
            readable,
            workspaces: patterns.map(|p| p.iter().map(|p| String::from(*p)).collect()),
            has_workspaces: true,
            ..Manifest::default()
        }
    }

    /// A readable manifest named `name` (`None`: no string `name`) with no
    /// `workspaces` key.
    fn named(folder: &str, name: Option<&str>) -> Manifest {
        Manifest {
            folder: String::from(folder),
            name: name.map(String::from),
            readable: true,
            ..Manifest::default()
        }
    }

    /// Decision 2 of #382, as bun 1.3.14 and 1.1.45 walk (review run 1 of
    /// PR #387, ADR-107 Record): which folders are workspace members, so
    /// that a bun lockfile there is not counted. The first manifest
    /// strictly above the folder with a `workspaces` key decides; its
    /// patterns must all be told, one must match the folder, and every
    /// folder they match that holds a `package.json` must have a
    /// non-empty string `name`.
    #[test]
    fn member_bun_lockfile_table() {
        let tree = tree_of(&[
            "package.json",
            "pkgs/a/package.json",
            "pkgs/b/package.json",
            "pkgs/a/b/package.json",
            "pkgs/.a/package.json",
            "pkgs/empty/README",
            "tools/package.json",
            "tools/sub/package.json",
            "tools/x/package.json",
        ]);
        let root = root_with("", Some(&["pkgs/*", "tools/sub"]), true);
        let members = vec![
            named("pkgs/a", Some("a")),
            named("pkgs/b", Some("b")),
            named("pkgs/a/b", Some("ab")),
            named("pkgs/.a", Some("dot")),
            named("tools", Some("t")),
            named("tools/sub", Some("sub")),
            named("tools/x", Some("x")),
        ];
        // `members` with each manifest of `replace` put in its folder's
        // place (or added), and `root`.
        let with = |root: &Manifest, replace: Vec<Manifest>| -> Vec<Manifest> {
            let mut all = vec![root.clone()];
            for m in &members {
                if !replace.iter().any(|r| r.folder == m.folder) {
                    all.push(m.clone());
                }
            }
            all.extend(replace);
            all
        };
        let without = |folder: &str| -> Vec<Manifest> {
            with(&root, Vec::new())
                .into_iter()
                .filter(|m| m.folder != folder)
                .collect()
        };
        let unreadable = |folder: &str| Manifest {
            folder: String::from(folder),
            ..Manifest::default()
        };
        let own_key = Manifest {
            has_workspaces: true,
            workspaces: Some(Vec::new()),
            ..named("tools/sub", Some("sub"))
        };
        let rows: Vec<(&str, Vec<Manifest>, &str, bool)> = vec![
            ("a member", with(&root, vec![]), "pkgs/a", true),
            // bun goes on past a manifest without the key.
            (
                "a member below a manifest without the key",
                with(&root, vec![]),
                "tools/sub",
                true,
            ),
            // bun's walk starts above the folder: its own key is no root.
            (
                "a member with a key of its own",
                with(&root, vec![own_key]),
                "tools/sub",
                true,
            ),
            (
                "two segments under *",
                with(&root, vec![]),
                "pkgs/a/b",
                false,
            ),
            (
                "a dot segment under *",
                with(&root, vec![]),
                "pkgs/.a",
                false,
            ),
            ("no package.json", with(&root, vec![]), "pkgs/c", false),
            ("matched by no pattern", with(&root, vec![]), "tools", false),
            ("the root", with(&root, vec![]), "", false),
            (
                "a negation among the patterns",
                with(
                    &root_with("", Some(&["pkgs/*", "!pkgs/a", "tools/sub"]), true),
                    vec![],
                ),
                "pkgs/a",
                false,
            ),
            (
                "the root unreadable",
                with(
                    &root_with("", Some(&["pkgs/*", "tools/sub"]), false),
                    vec![],
                ),
                "pkgs/a",
                false,
            ),
            // Review run 1 of PR #387: the nearest key decides.
            (
                "the nearest key matches nothing",
                with(&root, vec![root_with("tools", Some(&["other"]), true)]),
                "tools/sub",
                false,
            ),
            (
                "the nearest key is an object without packages",
                with(&root, vec![root_with("tools", None, true)]),
                "tools/sub",
                false,
            ),
            (
                "the nearest key is empty",
                with(&root, vec![root_with("tools", Some(&[]), true)]),
                "tools/sub",
                false,
            ),
            (
                "the nearest key matches",
                with(&root, vec![root_with("tools", Some(&["sub", "x"]), true)]),
                "tools/sub",
                true,
            ),
            (
                "the nearest key matches, a sibling under it unnamed",
                with(
                    &root,
                    vec![
                        root_with("tools", Some(&["sub", "x"]), true),
                        named("tools/x", None),
                    ],
                ),
                "tools/sub",
                false,
            ),
            // Review run 1 of PR #387: every member named.
            (
                "the member unnamed",
                with(&root, vec![named("tools/sub", None)]),
                "tools/sub",
                false,
            ),
            (
                "the member's name empty",
                with(&root, vec![named("tools/sub", Some(""))]),
                "tools/sub",
                false,
            ),
            (
                "another member unnamed",
                with(&root, vec![named("pkgs/b", None)]),
                "tools/sub",
                false,
            ),
            (
                "another member unreadable",
                with(&root, vec![unreadable("pkgs/b")]),
                "pkgs/a",
                false,
            ),
            (
                "another member not read",
                without("pkgs/b"),
                "pkgs/a",
                false,
            ),
            // An unnamed folder the patterns do not match is no member.
            (
                "an unnamed non-member",
                with(&root, vec![named("pkgs/a/b", None)]),
                "pkgs/a",
                true,
            ),
            (
                "a manifest in between unreadable",
                with(&root, vec![unreadable("tools")]),
                "tools/sub",
                false,
            ),
            (
                "a manifest in between not read",
                without("tools"),
                "tools/sub",
                false,
            ),
            (
                "no key above",
                with(&named("", Some("r")), vec![]),
                "pkgs/a",
                false,
            ),
            (
                "a folder name that is a prefix",
                with(
                    &named("", Some("r")),
                    vec![root_with("pkg", Some(&["s/a"]), true)],
                ),
                "pkgs/a",
                false,
            ),
        ];
        for (name, manifests, folder, want) in rows {
            assert_eq!(workspace_member(&manifests, &tree, folder), want, "{name}");
        }
    }

    /// Review run 2 of PR #387: bun 1.3.14 and 1.1.45 give the root up
    /// when a pattern of literal segments names a folder without a
    /// `package.json` (missing or not), and follow a `package.json` that is
    /// a link, which the probe does not read. Each makes `tools/sub` no
    /// member; under `*` a folder without one stays harmless.
    #[test]
    fn member_fails_closed_table() {
        let files = [
            "package.json",
            "pkgs/a/package.json",
            "tools/package.json",
            "tools/sub/package.json",
        ];
        let manifests = |patterns: &[&str]| {
            vec![
                root_with("", Some(patterns), true),
                named("pkgs/a", Some("a")),
                named("tools", Some("t")),
                named("tools/sub", Some("sub")),
            ]
        };
        let base: &[&str] = &["pkgs/*", "tools/sub"];
        // Name, the root's patterns, files beyond `files`, links, member.
        type Row<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str], bool);
        let rows: Vec<Row> = vec![
            ("control", base, &[], &[], true),
            (
                "a literal folder without a package.json",
                &["pkgs/*", "tools/sub", "docs"],
                &["docs/README.md"],
                &[],
                false,
            ),
            (
                "a literal folder missing",
                &["pkgs/*", "tools/sub", "docs"],
                &[],
                &[],
                false,
            ),
            (
                "a literal folder whose package.json is a link",
                &["pkgs/*", "tools/sub", "docs"],
                &[],
                &["docs/package.json"],
                false,
            ),
            (
                "a matched package.json that is a link",
                base,
                &[],
                &["pkgs/x/package.json"],
                false,
            ),
            (
                "a package.json on the walk that is a link",
                base,
                &[],
                &["tools/package.json"],
                false,
            ),
            (
                "a folder under * without a package.json",
                base,
                &["pkgs/empty/README.md"],
                &[],
                true,
            ),
            (
                "a link no pattern matches",
                base,
                &[],
                &["other/package.json"],
                true,
            ),
        ];
        for (name, patterns, extra, links, want) in rows {
            let mut paths: Vec<&str> = files
                .iter()
                .copied()
                .filter(|f| !links.contains(f))
                .collect();
            paths.extend(extra);
            let mut tree = tree_of(&paths);
            tree.others = links
                .iter()
                .map(|l| boneli_app::TreePath::parse(l.as_bytes()).expect("tree path"))
                .collect();
            let mut read = manifests(patterns);
            read.retain(|m| !links.contains(&format!("{}/package.json", m.folder).as_str()));
            assert_eq!(workspace_member(&read, &tree, "tools/sub"), want, "{name}");
        }
    }

    /// Every prefix of every fixture gives a file or a refusal, never a
    /// panic.
    #[test]
    fn lockfile_readers_take_every_prefix() {
        let fixtures: Vec<(&str, String)> = vec![
            (
                "yarn.lock",
                format!(
                    "{HEAD}{}",
                    entry("@s/n@npm:^1, n@npm:2", "n@npm:1.0.0", "hard")
                ),
            ),
            (
                "package-lock.json",
                npm_text(
                    2,
                    r#", "node_modules/@s/n": {"version": "1.0.0", "resolved": "https://r.invalid/n.tgz", "integrity": "sha512-A"}"#,
                    r#", "dependencies": {"a": {"version": "file:x"}}"#,
                ),
            ),
            (
                "bun.lock",
                String::from(
                    "{\n  \"lockfileVersion\": 1, // c\n  \"workspaces\": {},\n  \"packages\": {\"@s/a/n\": [\"n@1.0.0\", \"\", {}, \"sha512-A\"],},\n}\n",
                ),
            ),
            (
                ".yarnrc.yml",
                String::from("nodeLinker: \"node-modules\"\nplugins:\n  - x\nnpmScopes: {a: 1}\n"),
            ),
            (".npmrc", String::from("pnpmfile = \"x\"\n")),
        ];
        for (name, text) in fixtures {
            let bytes = text.as_bytes();
            for end in 0..=bytes.len() {
                let part = &bytes[..end];
                match name {
                    ".yarnrc.yml" => drop(yarnrc(part)),
                    ".npmrc" => drop(npmrc_names_a_pnpmfile(part)),
                    _ => drop(lockfile(name, part)),
                }
            }
        }
    }
}
