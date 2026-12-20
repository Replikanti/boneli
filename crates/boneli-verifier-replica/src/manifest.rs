//! The base's tracked `package.json` files as the per-fix probe resolves
//! package names through them (ADR-091, D4; review run 3 of PR #336) and
//! Node subpath imports through their `imports` field (#347, ADR-101 D1),
//! and the `tsconfig` field a configuration `extends` of a package reads.

use boneli_app::check_probe::{MAX_PLACE_BYTES, Manifest};
use boneli_json::{Limits, MAX_DEPTH, Value, parse};

/// The manifest of the package in `folder` from the bytes of its
/// `package.json`; not `readable`, with nothing else in it, when there are
/// none or they are no JSON object [`parse`] takes (after a byte order
/// mark, which npm skips) below [`MAX_PLACE_BYTES`], the size bound of
/// every file the probe reads. A value takes at least one byte, so the
/// same number bounds the values.
pub(crate) fn manifest(folder: &str, bytes: Option<&[u8]>) -> Manifest {
    let unreadable = Manifest {
        folder: String::from(folder),
        ..Manifest::default()
    };
    let bytes = bytes.map(|b| b.strip_prefix("\u{feff}".as_bytes()).unwrap_or(b));
    let root = Limits::new(MAX_PLACE_BYTES, MAX_DEPTH, MAX_PLACE_BYTES)
        .ok()
        .and_then(|limits| parse(bytes?, &limits).ok())
        .filter(|root| root.as_object().is_some());
    let Some(root) = root else {
        return unreadable;
    };
    let mut maps = Vec::new();
    for key in ["types", "typings", "main"] {
        if let Some(target) = root.get(key).and_then(Value::as_str) {
            maps.push((String::new(), String::from(target)));
        }
    }
    if let Some(exports) = root.get("exports") {
        let paths = exports
            .as_object()
            .filter(|o| o.keys().all(|k| k.starts_with('.')));
        match paths {
            Some(paths) => {
                for (path, target) in paths.iter() {
                    let path = path.trim_start_matches('.').trim_start_matches('/');
                    strings(target, path, &mut maps);
                }
            }
            None => strings(exports, "", &mut maps),
        }
    }
    // As a configuration `extends` reads it: keys as written, `tsc`'s
    // reading of keys that are not all subpaths (review run 2 of PR #367).
    let config_exports = root.get("exports").map(|exports| {
        let mut entries = Vec::new();
        let object = exports.as_object();
        let dotted = |o: &boneli_json::Object| o.keys().filter(|k| k.starts_with('.')).count();
        match object {
            Some(o) if dotted(o) == o.len() => {
                for (path, target) in o.iter() {
                    strings(target, path, &mut entries);
                }
            }
            Some(o) if dotted(o) > 0 => {
                if let Some(main) = o.get(".") {
                    strings(main, ".", &mut entries);
                }
            }
            _ => strings(exports, ".", &mut entries),
        }
        entries
    });
    let versions = root.get("typesVersions").and_then(Value::as_object);
    for (_, paths) in versions.into_iter().flat_map(|v| v.iter()) {
        for (path, target) in paths.as_object().into_iter().flat_map(|p| p.iter()) {
            strings(target, path.trim_start_matches("./"), &mut maps);
        }
    }
    let mut imports = Vec::new();
    let table = root.get("imports").and_then(Value::as_object);
    for (key, target) in table.into_iter().flat_map(|t| t.iter()) {
        if key.starts_with('#') {
            strings(target, key, &mut imports);
        }
    }
    let tables: Vec<&boneli_json::Object> = [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .filter_map(|table| root.get(table)?.as_object())
    .collect();
    let declares = tables
        .iter()
        .flat_map(|table| table.keys().map(String::from))
        .collect();
    // How each name is declared (review run 3 of PR #367).
    let (mut registry, mut workspace, mut aliased) = (Vec::new(), Vec::new(), Vec::new());
    for (name, spec) in tables.iter().flat_map(|table| table.iter()) {
        let list = match spec.as_str() {
            Some(spec) if registry_range(spec) => &mut registry,
            Some(spec) if spec.strip_prefix("workspace:").is_some_and(registry_range) => {
                &mut workspace
            }
            _ => &mut aliased,
        };
        list.push(String::from(name));
    }
    let mut overrides = Vec::new();
    let pnpm = root.get("pnpm");
    for field in [
        root.get("overrides"),
        root.get("resolutions"),
        pnpm.and_then(|p| p.get("overrides")),
        pnpm.and_then(|p| p.get("patchedDependencies")),
    ]
    .into_iter()
    .flatten()
    {
        override_keys(field, &mut overrides);
    }
    Manifest {
        name: root.get("name").and_then(Value::as_str).map(String::from),
        maps,
        declares,
        imports,
        tsconfig: root
            .get("tsconfig")
            .and_then(Value::as_str)
            .map(String::from),
        exports: config_exports,
        types_versions: root.get("typesVersions").is_some(),
        registry,
        workspace,
        aliased,
        overrides,
        readable: true,
        workspaces: workspaces(&root),
        has_workspaces: root.get("workspaces").is_some(),
        ..unreadable
    }
}

/// The `workspaces` patterns of a manifest (#382, ADR-107 D1): its
/// `workspaces` array, or the array under `workspaces.packages` (Yarn
/// classic's form, which bun reads too), when every element is a string;
/// `None` for any other value or none.
fn workspaces(root: &Value) -> Option<Vec<String>> {
    let field = root.get("workspaces")?;
    let list = match field.as_array() {
        Some(list) => list,
        None => field.as_object()?.get("packages")?.as_array()?,
    };
    list.iter().map(|p| p.as_str().map(String::from)).collect()
}

/// Whether `spec`, the value a dependency table gives a name, takes the
/// package from the registry (review run 3 of PR #367): a semver range or
/// a dist-tag, the only forms npm (`npm-package-arg`), Yarn and pnpm read
/// as a registry package. So it holds only the characters ranges and tags
/// are written in (ASCII letters and digits, blanks and `.-+_*^~<>=|`),
/// which leaves out every protocol (a `:`: `file:`, `link:`, `portal:`,
/// `workspace:`, `npm:`, `patch:`, `catalog:`, git and URLs), a path or a
/// host shorthand (a `/` or a `\`) and a `@`; does not start with `.`
/// (a path to `npm-package-arg`); and does not end in `.tgz`, `.tar` or
/// `.tar.gz`, which it reads as a tarball file. Empty is `*`.
pub(crate) fn registry_range(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    spec.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" .-+_*^~<>=|".contains(&b))
        && !spec.starts_with('.')
        && ![".tgz", ".tar", ".tar.gz"]
            .iter()
            .any(|end| lower.ends_with(end))
}

/// Adds every key of the override table `field` to `keys`, the keys of
/// nested objects too (npm's `overrides` nests them under a parent). A
/// table that is no object adds an empty key, which names every package.
fn override_keys(field: &Value, keys: &mut Vec<String>) {
    let Some(table) = field.as_object() else {
        keys.push(String::new());
        return;
    };
    for (key, value) in table.iter() {
        keys.push(String::from(key));
        if value.as_object().is_some() {
            override_keys(value, keys);
        }
    }
}

/// Adds `path` with every string in `target`: the conditions and the
/// alternatives a resolution may take.
fn strings(target: &Value, path: &str, maps: &mut Vec<(String, String)>) {
    if let Some(target) = target.as_str() {
        maps.push((String::from(path), String::from(target)));
    }
    for inner in target.as_array().unwrap_or_default() {
        strings(inner, path, maps);
    }
    for (_, inner) in target.as_object().into_iter().flat_map(|o| o.iter()) {
        strings(inner, path, maps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps(text: &str) -> Vec<(String, String)> {
        manifest("p", Some(text.as_bytes())).maps
    }

    fn pairs(want: &[(&str, &str)]) -> Vec<(String, String)> {
        want.iter()
            .map(|(a, b)| (String::from(*a), String::from(*b)))
            .collect()
    }

    /// Review run 2 of PR #367: `exports` as a configuration `extends`
    /// reads it, keys as written, and whether `typesVersions` is set.
    #[test]
    fn manifest_config_exports_table() {
        let got = |text: &str| {
            let m = manifest("p", Some(text.as_bytes()));
            (m.exports, m.types_versions)
        };
        for (text, want, versions) in [
            ("{}", None, false),
            (
                r#"{"exports": "./a.json"}"#,
                Some(pairs(&[(".", "./a.json")])),
                false,
            ),
            (
                r#"{"exports": {"types": "./t.json", "default": ["./d.json", null]}}"#,
                Some(pairs(&[(".", "./t.json"), (".", "./d.json")])),
                false,
            ),
            (
                r#"{"exports": {".": "./m.json", "./*": {"x": "./c/*.json"}, "./": "./f/", "./no": null}}"#,
                Some(pairs(&[
                    (".", "./m.json"),
                    ("./*", "./c/*.json"),
                    ("./", "./f/"),
                ])),
                false,
            ),
            (
                r#"{"exports": {".": "./m.json", "./a": "./a.json", "import": "./i.json"}}"#,
                Some(pairs(&[(".", "./m.json")])),
                false,
            ),
            (
                r#"{"exports": {"./a": "./a.json", "import": "./i.json"}}"#,
                Some(vec![]),
                false,
            ),
            (r#"{"exports": null}"#, Some(vec![]), false),
            (r#"{"typesVersions": {}}"#, None, true),
        ] {
            assert_eq!(got(text), (want, versions), "{text}");
        }
    }

    /// The fields a package's entry and paths stand in.
    #[test]
    fn manifest_maps_table() {
        for (text, want) in [
            ("{}", &[][..]),
            (
                r#"{"main":"./a.js","types":"a.d.ts","typings":"b.d.ts","module":1}"#,
                &[("", "a.d.ts"), ("", "b.d.ts"), ("", "./a.js")],
            ),
            (r#"{"exports":"./a.ts"}"#, &[("", "./a.ts")]),
            (
                r#"{"exports":{"import":"./a.ts","types":["./b.ts",{"x":"./c.ts"}]}}"#,
                &[("", "./a.ts"), ("", "./b.ts"), ("", "./c.ts")],
            ),
            (
                r#"{"exports":{".":{"types":"./a.ts"},"./lib/*":"./src/*.ts","./no":null}}"#,
                &[("", "./a.ts"), ("lib/*", "./src/*.ts")],
            ),
            // Mixed keys, which Node refuses: read as conditions.
            (
                r#"{"exports":{".":"./a.ts","import":"./b.ts"}}"#,
                &[("", "./a.ts"), ("", "./b.ts")],
            ),
            (
                r#"{"typesVersions":{"*":{"*":["./types/*","./*"],"./i":["i.ts"]}}}"#,
                &[("*", "./types/*"), ("*", "./*"), ("i", "i.ts")],
            ),
        ] {
            assert_eq!(maps(text), pairs(want), "{text}");
        }
    }

    /// The `tsconfig` field, a string only (review run 1 of PR #367).
    #[test]
    fn manifest_tsconfig_field() {
        let field = |text: &str| manifest("p", Some(text.as_bytes())).tsconfig;
        assert_eq!(
            field(r#"{"tsconfig":"./base.json"}"#).as_deref(),
            Some("./base.json")
        );
        assert_eq!(field(r#"{"tsconfig":1}"#), None);
        assert_eq!(field("{}"), None);
    }

    /// Node subpath imports (#347, ADR-101 D1): `#` keys only, every
    /// string of a value, conditions and arrays included, `null` none.
    #[test]
    fn manifest_imports_table() {
        let imports = |text: &str| manifest("p", Some(text.as_bytes())).imports;
        for (text, want) in [
            ("{}", &[][..]),
            (r##"{"imports":{"#a":"./a.ts"}}"##, &[("#a", "./a.ts")]),
            (
                r##"{"imports":{"#x/*":{"types":"./t/*.d.ts","default":["./s/*.ts",{"node":"./n/*.js"}]}}}"##,
                &[
                    ("#x/*", "./t/*.d.ts"),
                    ("#x/*", "./s/*.ts"),
                    ("#x/*", "./n/*.js"),
                ],
            ),
            (r##"{"imports":{"a":"./a.ts","#n":null}}"##, &[]),
            (r##"{"imports":"./a.ts"}"##, &[]),
        ] {
            assert_eq!(imports(text), pairs(want), "{text}");
        }
    }

    /// Review run 3 of PR #367: the values a registry install takes, and
    /// every form `npm-package-arg`, Yarn or pnpm reads as another source.
    #[test]
    fn registry_range_table() {
        for spec in [
            "",
            "*",
            "1",
            "^1.2.0",
            "~5.0",
            "1.x",
            ">=1 <3 || 4.x",
            "1.0.0 - 2.0.0",
            "55.0.0-canary-20251230-fc48ddc",
            "1.0.0+build.1",
            "latest",
            "next_tag",
        ] {
            assert!(registry_range(spec), "{spec:?}");
        }
        for spec in [
            "file:./tooling",
            "link:../b",
            "portal:./b",
            "workspace:*",
            "npm:b@1",
            "patch:b@1#./p.patch",
            "catalog:",
            "git+https://example.invalid/b.git",
            "https://example.invalid/b.tgz",
            "github:acme/b",
            "acme/b",
            "./tooling",
            "../b",
            "/abs",
            "~/b",
            ".5",
            "b-1.0.0.tgz",
            "b.TAR",
            "b.tar.gz",
            "C:\\b",
            "b@1",
            "1\t2",
        ] {
            assert!(!registry_range(spec), "{spec:?}");
        }
    }

    /// Review run 3 of PR #367: each declared name by its form, and the
    /// override keys of every table, nested `overrides` keys included; a
    /// table that is no object gives the empty key.
    #[test]
    fn manifest_declarations_and_overrides() {
        let m = manifest(
            "",
            Some(
                br#"{"dependencies": {"a": "^1", "b": "file:./b", "c": 1},
                     "devDependencies": {"d": "workspace:*", "e": "workspace:f@*", "g": "latest"},
                     "overrides": {"h": {"i": "1", ".": "2"}, "j@1": "2"},
                     "resolutions": {"**/k": "portal:./k"},
                     "pnpm": {"overrides": {"l>m": "1"}, "patchedDependencies": {"n@1.0.0": "p.patch"}}}"#,
            ),
        );
        assert_eq!(m.registry, ["a", "g"]);
        assert_eq!(m.workspace, ["d"]);
        assert_eq!(m.aliased, ["b", "c", "e"]);
        assert_eq!(
            m.overrides,
            ["h", "i", ".", "j@1", "**/k", "l>m", "n@1.0.0"]
        );
        let odd = manifest(
            "",
            Some(br#"{"overrides": "x", "pnpm": {"overrides": []}}"#),
        );
        assert_eq!(odd.overrides, ["", ""]);
        assert_eq!(manifest("", Some(b"{}")).overrides, Vec::<String>::new());
    }

    /// The name and every dependency table; what is no manifest is not
    /// readable.
    #[test]
    fn manifest_names_and_refusals() {
        let got = manifest(
            "packages/a",
            Some(
                "\u{feff}{\"name\":\"@s/a\",\"dependencies\":{\"b\":\"1\"},\"devDependencies\":{\"c\":\"1\"},\
                 \"peerDependencies\":{\"d\":\"1\"},\"optionalDependencies\":{\"@s/e\":\"*\"}}"
                    .as_bytes(),
            ),
        );
        assert!(got.readable);
        assert_eq!(got.folder, "packages/a");
        assert_eq!(got.name.as_deref(), Some("@s/a"));
        assert_eq!(got.declares, ["b", "c", "d", "@s/e"]);
        let big = format!("{{\"name\":\"a\"}}{}", " ".repeat(MAX_PLACE_BYTES));
        for bad in [
            None,
            Some(&b""[..]),
            Some(b"[]"),
            Some(b"{\"name\":\"a\",}"),
            Some(b"{\"name\":\"a\",\"name\":\"b\"}"),
            Some(big.as_bytes()),
        ] {
            let got = manifest("p", bad);
            assert_eq!((got.readable, &got.name), (false, &None));
            assert_eq!(got.folder, "p");
        }
    }

    /// #382: the `workspaces` patterns, as an array or under
    /// `workspaces.packages`; any other value is none.
    #[test]
    fn manifest_workspaces_table() {
        let got = |text: &str| manifest("p", Some(text.as_bytes())).workspaces;
        let some = |want: &[&str]| Some(want.iter().map(|w| String::from(*w)).collect());
        for (text, want) in [
            ("{}", None),
            (
                r#"{"workspaces": ["pkgs/*", "apps/web"]}"#,
                some(&["pkgs/*", "apps/web"]),
            ),
            (r#"{"workspaces": []}"#, some(&[])),
            (
                r#"{"workspaces": {"packages": ["pkgs/*"]}}"#,
                some(&["pkgs/*"]),
            ),
            (
                r#"{"workspaces": {"packages": ["pkgs/*"], "nohoist": ["x"]}}"#,
                some(&["pkgs/*"]),
            ),
            (r#"{"workspaces": {"nohoist": ["x"]}}"#, None),
            (r#"{"workspaces": "pkgs/*"}"#, None),
            (r#"{"workspaces": 1}"#, None),
            (r#"{"workspaces": ["pkgs/*", 1]}"#, None),
            (r#"{"workspaces": {"packages": "pkgs/*"}}"#, None),
        ] {
            assert_eq!(got(text), want, "{text}");
        }
        assert_eq!(manifest("p", Some(b"{")).workspaces, None);
        // #382 review run 1 of PR #387: the key whatever its value, which
        // stops bun's walk from a member folder.
        let key = |text: &str| manifest("p", Some(text.as_bytes())).has_workspaces;
        for (text, want) in [
            ("{}", false),
            (r#"{"name": "workspaces"}"#, false),
            (r#"{"workspaces": ["pkgs/*"]}"#, true),
            (r#"{"workspaces": []}"#, true),
            (r#"{"workspaces": {"nohoist": ["x"]}}"#, true),
            (r#"{"workspaces": null}"#, true),
            (r#"{"workspaces": 1}"#, true),
        ] {
            assert_eq!(key(text), want, "{text}");
        }
        assert!(!manifest("p", Some(b"{")).has_workspaces);
    }
}
