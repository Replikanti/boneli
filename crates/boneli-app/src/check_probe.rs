//! The plants of the code-check probe (#281, ADR-079 D1 and D2): which
//! tracked files of a commit may carry a planted finding, the order a
//! fresh id reads them in, and the two texts planted into them.
//!
//! The probe runs a declared check in two pods, each with the same files
//! changed: pod L with [`CodeCheck::Lint`]'s plant appended to every
//! place, pod T with [`CodeCheck::Typecheck`]'s. A check that reacts to
//! its input reports its own plant and stays clean without it. Everything
//! here is pure: the caller lists the tree, reads the files and makes the
//! workspaces.
//!
//! - **Candidates** ([`candidates`]): the commit's regular files with a
//!   TypeScript extension when a typecheck is declared and the tree has
//!   one, else with a TypeScript or JavaScript extension; no declaration
//!   file, no component starting with `.`, no `node_modules` component, no
//!   `.config.` in the file name, no file a suite routes, nothing at or
//!   beneath a runner path, and at most [`MAX_PLACE_PATH_BYTES`].
//! - **Places** ([`places`]): the candidates read in the order
//!   [`place_order`] draws from a fresh id, each kept when
//!   [`accepted`] takes its content, until [`PROBE_PLACES`] are kept or
//!   [`PROBE_READS`] were read.
//! - **Plants** ([`planted`]): the file with its trailing whitespace
//!   removed, two line ends, the plant, one line end, in the file's own
//!   line end and semicolon style.

use alloc::string::String;
use alloc::vec::Vec;

use crate::build_environment::{pick, route};
use crate::git::TreeFiles;
use crate::path::RelativePath;
use crate::replica::{CodeCheck, SuiteInfo};

/// The most places one probe plants into: 8 (ADR-079, D1). With a share
/// `q` of the candidates outside an honest check's scope, all 8 fall
/// outside it with probability `q^8`; 8 is the smallest count with
/// `0.5^k <= 0.5 %`.
pub const PROBE_PLACES: usize = 8;

/// The most candidates one probe reads: 4 × [`PROBE_PLACES`] (ADR-079,
/// D1). With half the candidates skipped, fewer than 8 are kept with
/// probability `P(Bin(32, 0.5) < 8)`, 0.11 %.
pub const PROBE_READS: usize = 4 * PROBE_PLACES;

/// The longest path a place may have, in bytes, inclusive (ADR-079, D1).
pub const MAX_PLACE_PATH_BYTES: usize = 1_024;

/// The largest file a place may be, in bytes, inclusive: Biome's
/// documented default `files.maxSize`, above which a default Biome skips
/// the file, so the place would be blind (ADR-079, D1).
pub const MAX_PLACE_BYTES: usize = 1_048_576;

/// The TypeScript extensions a place may have.
pub const TYPESCRIPT_EXTENSIONS: [&str; 4] = [".ts", ".tsx", ".mts", ".cts"];

/// The JavaScript extensions a place may have when no TypeScript place is
/// taken.
pub const JAVASCRIPT_EXTENSIONS: [&str; 4] = [".js", ".jsx", ".mjs", ".cjs"];

/// Declaration files: no code, so never a place.
pub const DECLARATION_EXTENSIONS: [&str; 3] = [".d.ts", ".d.mts", ".d.cts"];

/// Text that switches a tool off for a file or a line; a file holding any
/// of these bytes is skipped (ADR-079, D1): a byte match, so a comment or
/// a string that only names one is skipped too.
pub const SUPPRESSIONS: [&str; 6] = [
    "@ts-nocheck",
    "@ts-ignore",
    "@ts-expect-error",
    "eslint-disable",
    "biome-ignore",
    "oxlint-disable",
];

/// The lint plant's lines, `;` standing for a statement's end (ADR-079,
/// D2): `debugger`, a `switch` with two `case 1:` labels and an empty
/// object pattern, each in the recommended sets of ESLint
/// (`no-debugger`, `no-duplicate-case`, `no-empty-pattern`), Biome
/// (`noDebugger`, `noDuplicateCase`, `noEmptyPattern`) and oxlint, and
/// none a TypeScript error; then [`PLANT_COMMENT`], so both plants have
/// [`PLANT_LINES`] lines.
pub const LINT_PLANT: [&str; PLANT_LINES] = [
    "debugger;",
    "switch (Math.random()) {",
    "  case 1:",
    "    break;",
    "  case 1:",
    "    break;",
    "}",
    "const {} = {};",
    PLANT_COMMENT,
];

/// The type plant's lines (ADR-079, D2): a call that passes a boolean
/// where a number goes, TypeScript's TS2345, valid JavaScript with no
/// side effect that no rule of those sets flags; then empty line comments
/// and [`PLANT_COMMENT`], so it has as many lines as the lint plant. It
/// is the shorter in every style, so its last line takes the fill.
pub const TYPE_PLANT: [&str; PLANT_LINES] = [
    "Math.max(true);",
    "//",
    "//",
    "//",
    "//",
    "//",
    "//",
    "//",
    PLANT_COMMENT,
];

/// The lines of each plant: the two are equal in line count and, padded
/// by [`plant_text`], in bytes, so a check that knows the base files'
/// sizes cannot tell pod L from pod T by growth (ADR-079, D2).
pub const PLANT_LINES: usize = 9;

/// The last line of both plants: a plain line comment, which no lint rule
/// of the recommended sets and no type rule reports. The shorter plant's
/// last line is extended by [`PLANT_FILL`].
pub const PLANT_COMMENT: &str = "// boneli code-check probe";

/// What extends the shorter plant's last comment to the longer one's
/// length in the same style.
pub const PLANT_FILL: char = '.';

/// Which extensions the candidates have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// TypeScript only: a typecheck is declared and the tree has a
    /// TypeScript candidate.
    TypeScript,
    /// TypeScript and JavaScript.
    TypeScriptAndJavaScript,
}

/// The candidates of a tree, in ascending byte order of their paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidates {
    /// The extensions they were taken by.
    pub family: Family,
    /// The paths.
    pub files: Vec<RelativePath>,
}

/// One place: a candidate whose content [`accepted`] took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The file.
    pub path: RelativePath,
    /// Its content at the commit.
    pub content: String,
}

/// Whether `path` is `dir` or beneath it.
fn at_or_beneath(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Every rule of a candidate but the extension family (module
/// documentation).
fn eligible(path: &str, suites: &[SuiteInfo], runner_paths: &[RelativePath]) -> bool {
    if path.len() > MAX_PLACE_PATH_BYTES {
        return false;
    }
    if path
        .split('/')
        .any(|c| c.starts_with('.') || c == "node_modules")
    {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.contains(".config.") || DECLARATION_EXTENSIONS.iter().any(|x| name.ends_with(x)) {
        return false;
    }
    route(name, suites).is_none() && !runner_paths.iter().any(|r| at_or_beneath(path, r.as_str()))
}

fn has_extension(path: &str, extensions: &[&str]) -> bool {
    extensions.iter().any(|x| path.ends_with(x))
}

/// The candidates of `tree` for a probe of `checks` (ADR-079, D1): its
/// regular files only ([`TreeFiles::files`]; a symlink or a gitlink is
/// never one), by the rules of the module documentation.
pub fn candidates(
    tree: &TreeFiles,
    checks: &[CodeCheck],
    suites: &[SuiteInfo],
    runner_paths: &[RelativePath],
) -> Candidates {
    let eligible: Vec<&RelativePath> = tree
        .files
        .iter()
        .filter(|f| eligible(f.as_str(), suites, runner_paths))
        .collect();
    let typescript = checks.contains(&CodeCheck::Typecheck)
        && eligible
            .iter()
            .any(|f| has_extension(f.as_str(), &TYPESCRIPT_EXTENSIONS));
    let family = if typescript {
        Family::TypeScript
    } else {
        Family::TypeScriptAndJavaScript
    };
    let mut files: Vec<RelativePath> = eligible
        .into_iter()
        .filter(|f| {
            has_extension(f.as_str(), &TYPESCRIPT_EXTENSIONS)
                || (!typescript && has_extension(f.as_str(), &JAVASCRIPT_EXTENSIONS))
        })
        .cloned()
        .collect();
    files.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    Candidates { family, files }
}

/// The first `min(n, PROBE_READS)` indexes of `0..n` in the order the
/// fresh `id` draws them, without replacement (ADR-079, D1): draw `k`
/// takes `pick(id, k)` of the indexes left. The same id gives the same
/// order on every replay.
pub fn place_order(id: &str, n: usize) -> Vec<usize> {
    let mut left: Vec<usize> = (0..n).collect();
    let mut order = Vec::new();
    for k in 0..n.min(PROBE_READS) {
        let draw = u64::try_from(k).unwrap_or(u64::MAX).to_le_bytes();
        let at = pick(&[id.as_bytes(), &draw], left.len());
        order.push(left.remove(at));
    }
    order
}

/// The content of a candidate as a place takes it, or `None` when it is
/// skipped (ADR-079, D1): more than [`MAX_PLACE_BYTES`], not UTF-8 (never
/// converted lossily), or holding one of [`SUPPRESSIONS`].
pub fn accepted(content: &[u8]) -> Option<&str> {
    if content.len() > MAX_PLACE_BYTES {
        return None;
    }
    let text = core::str::from_utf8(content).ok()?;
    if SUPPRESSIONS.iter().any(|s| text.contains(s)) {
        return None;
    }
    Some(text)
}

/// The places of a probe (ADR-079, D1): `candidates` read through `read`
/// in [`place_order`]'s order, at most [`PROBE_READS`] reads, each kept
/// when [`accepted`] takes it, until [`PROBE_PLACES`] are kept. A file
/// `read` finds no content for (`None`) is skipped and counts as a read.
/// The first error of `read` ends it.
pub fn places<E>(
    candidates: &[RelativePath],
    id: &str,
    mut read: impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
) -> Result<Vec<Place>, E> {
    let mut kept = Vec::new();
    for at in place_order(id, candidates.len()) {
        let path = &candidates[at];
        if let Some(content) = read(path)?
            && let Some(text) = accepted(&content)
        {
            kept.push(Place {
                path: path.clone(),
                content: String::from(text),
            });
            if kept.len() == PROBE_PLACES {
                break;
            }
        }
    }
    Ok(kept)
}

fn lines_of(check: CodeCheck) -> &'static [&'static str] {
    match check {
        CodeCheck::Lint => &LINT_PLANT,
        CodeCheck::Typecheck => &TYPE_PLANT,
    }
}

/// The plant of `check` with `line_end` after every line but the last, a
/// statement's `;` kept or dropped, and its last line, a comment, filled
/// with [`PLANT_FILL`] to the length of the other plant in the same style
/// where it is shorter (ADR-079, D2): both plants then add the same bytes
/// and lines to a file in every style.
pub fn plant_text(check: CodeCheck, line_end: &str, semicolons: bool) -> String {
    let mut out = raw_plant(check, line_end, semicolons);
    let other = match check {
        CodeCheck::Lint => CodeCheck::Typecheck,
        CodeCheck::Typecheck => CodeCheck::Lint,
    };
    let longer = raw_plant(other, line_end, semicolons).len();
    while out.len() < longer {
        out.push(PLANT_FILL);
    }
    out
}

/// The plant of `check` in a style, unpadded.
fn raw_plant(check: CodeCheck, line_end: &str, semicolons: bool) -> String {
    let mut out = String::new();
    for (n, line) in lines_of(check).iter().enumerate() {
        if n > 0 {
            out.push_str(line_end);
        }
        match line.strip_suffix(';') {
            Some(statement) if !semicolons => out.push_str(statement),
            _ => out.push_str(line),
        }
    }
    out
}

/// The file's line end: CRLF when its first line end is, else LF.
fn line_end_of(content: &str) -> &'static str {
    match content.find('\n') {
        Some(at) if content[..at].ends_with('\r') => "\r\n",
        _ => "\n",
    }
}

/// Whether some line of the file ends in `;` once its trailing
/// whitespace is removed.
fn ends_statements(content: &str) -> bool {
    content
        .split('\n')
        .any(|line| line.trim_end().ends_with(';'))
}

/// `content` with the plant of `check` appended (ADR-079, D2): its
/// trailing whitespace removed, two line ends, the plant, one line end;
/// an empty or blank file gets the plant and one line end only. The line
/// end is CRLF when the file's first line end is, else LF; statements end
/// in `;` when a line of the file does, else they have none, so a
/// formatter-aware lint finds no style finding in the other pod. A UTF-8
/// byte order mark stays where it is.
pub fn planted(content: &str, check: CodeCheck) -> String {
    let line_end = line_end_of(content);
    let semicolons = ends_statements(content);
    let kept = content.trim_end();
    let mut out = String::from(kept);
    if !kept.is_empty() {
        out.push_str(line_end);
        out.push_str(line_end);
    }
    out.push_str(&plant_text(check, line_end, semicolons));
    out.push_str(line_end);
    out
}

/// Whether `content` holds the plant of `check` as [`planted`] writes it,
/// in either line end and either semicolon style: what a stand-in check
/// that recognises the plants looks for (the in-memory adapter's).
pub fn holds_plant(content: &[u8], check: CodeCheck) -> bool {
    ["\n", "\r\n"].iter().any(|line_end| {
        [true, false].iter().any(|semicolons| {
            let text = plant_text(check, line_end, *semicolons);
            content.windows(text.len()).any(|w| w == text.as_bytes())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    fn path(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a valid path")
    }

    fn tree(files: &[&str]) -> TreeFiles {
        TreeFiles {
            files: files.iter().map(|f| path(f)).collect(),
            others: Vec::new(),
        }
    }

    fn suites() -> Vec<SuiteInfo> {
        vec![SuiteInfo {
            name: String::from("unit"),
            suffixes: vec![String::from(".test.ts")],
            min_passed: 1,
        }]
    }

    fn names(c: &Candidates) -> Vec<&str> {
        c.files.iter().map(RelativePath::as_str).collect()
    }

    const BOTH: [CodeCheck; 2] = [CodeCheck::Lint, CodeCheck::Typecheck];

    /// Declaration files, a `.config.` name, a dot directory, a
    /// `node_modules` component, a routed test file, a file at or
    /// beneath a runner path and a symlink are never candidates.
    #[test]
    fn places_skip_excluded_files() {
        let mut t = tree(&[
            "src/a.ts",
            "src/a.d.ts",
            "src/b.d.mts",
            "src/c.d.cts",
            "x.config.ts",
            ".storybook/a.ts",
            "a/node_modules/b.ts",
            "src/a.test.ts",
            "tools/gen.ts",
            "tools/deep/gen.ts",
            "toolsx/ok.ts",
            "lib/b.mts",
            "lib/c.cts",
            "lib/d.tsx",
        ]);
        t.others = vec![crate::path::TreePath::from(path("src/link.ts"))];
        let got = candidates(&t, &BOTH, &suites(), &[path("tools")]);
        assert_eq!(got.family, Family::TypeScript);
        assert_eq!(
            names(&got),
            [
                "lib/b.mts",
                "lib/c.cts",
                "lib/d.tsx",
                "src/a.ts",
                "toolsx/ok.ts"
            ]
        );
    }

    /// A path of 1,024 bytes is a candidate, one of 1,025 is not.
    #[test]
    fn place_path_bound_is_inclusive() {
        let at = |n: usize| format!("{}.ts", "a".repeat(n - 3));
        let (ok, over) = (at(1_024), at(1_025));
        assert_eq!((ok.len(), over.len()), (1_024, 1_025));
        let got = candidates(&tree(&[&ok, &over]), &BOTH, &[], &[]);
        assert_eq!(names(&got), [ok.as_str()]);
    }

    /// With a typecheck declared and a TypeScript candidate, only
    /// TypeScript; with lint alone, both families; with a typecheck and
    /// JavaScript only, the JavaScript family.
    #[test]
    fn typecheck_without_ts_uses_js_family() {
        let mixed = tree(&["a.js", "b.ts", "c.mjs", "d.cjs", "e.jsx", "f.json"]);
        let got = candidates(&mixed, &BOTH, &[], &[]);
        assert_eq!(
            (got.family, names(&got)),
            (Family::TypeScript, vec!["b.ts"])
        );
        let got = candidates(&mixed, &[CodeCheck::Lint], &[], &[]);
        assert_eq!(got.family, Family::TypeScriptAndJavaScript);
        assert_eq!(names(&got), ["a.js", "b.ts", "c.mjs", "d.cjs", "e.jsx"]);
        let js = tree(&["a.js", "b.d.ts", "c.ts"]);
        let got = candidates(&js, &BOTH, &[], &[path("c.ts")]);
        assert_eq!(got.family, Family::TypeScriptAndJavaScript);
        assert_eq!(names(&got), ["a.js"]);
    }

    /// A tree without a JavaScript or TypeScript candidate (Python only,
    /// or test files only) gives no place, so every check is refused.
    #[test]
    fn no_place_refuses_every_check() {
        let got = candidates(
            &tree(&["app.py", "src/a.test.ts", "README.md"]),
            &BOTH,
            &suites(),
            &[],
        );
        assert!(got.files.is_empty(), "{got:?}");
        let read = |_: &RelativePath| Ok::<_, ()>(Some(b"x".to_vec()));
        assert_eq!(places(&got.files, "id", read), Ok(Vec::new()));
    }

    /// The same id draws the same order, two ids another one, and the
    /// order is a draw without replacement of at most 32 indexes.
    #[test]
    fn places_follow_fresh_id() {
        let a = place_order("run-a", 50);
        assert_eq!(a, place_order("run-a", 50));
        assert_ne!(a, place_order("run-b", 50));
        assert_eq!(a.len(), 32);
        let mut sorted = a.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 32, "no index drawn twice");
        assert!(a.iter().all(|k| *k < 50));
        let mut all = place_order("run-a", 5);
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3, 4]);
        assert!(place_order("run-a", 0).is_empty());
    }

    fn many(n: usize) -> Vec<RelativePath> {
        (0..n).map(|k| path(&format!("src/f{k:02}.ts"))).collect()
    }

    /// Nine acceptable candidates give exactly 8 places, read in the
    /// draw's order.
    #[test]
    fn places_keep_the_first_8() {
        let files = many(9);
        let mut reads = Vec::new();
        let got = places(&files, "id", |p| {
            reads.push(p.clone());
            Ok::<_, ()>(Some(b"export const x = 1;\n".to_vec()))
        })
        .expect("read");
        // Literals, not the constants: a test that compares a constant
        // with itself pins nothing.
        assert_eq!(got.len(), 8);
        assert_eq!(reads.len(), 8);
        let order = place_order("id", 9);
        let want: Vec<&RelativePath> = order.iter().take(8).map(|k| &files[*k]).collect();
        assert_eq!(got.iter().map(|p| &p.path).collect::<Vec<_>>(), want);
    }

    /// 32 skipped reads end the search: a 33rd candidate that would be
    /// taken is not read.
    #[test]
    fn places_stop_after_32_reads() {
        let files = many(40);
        let order = place_order("id", 40);
        let unread = (0..40)
            .find(|k| !order.contains(k))
            .expect("8 left undrawn");
        let good = &files[unread];
        let mut reads = 0;
        let got = places(&files, "id", |p| {
            reads += 1;
            Ok::<_, ()>(Some(if p == good {
                b"export const x = 1;\n".to_vec()
            } else {
                vec![0xff]
            }))
        })
        .expect("read");
        assert!(got.is_empty(), "{got:?}");
        assert_eq!(reads, 32);
    }

    /// One acceptable file among 32 reads is enough for a probe.
    #[test]
    fn one_place_is_enough() {
        let files = many(40);
        let order = place_order("id", 40);
        let good = files[order[31]].clone();
        let got = places(&files, "id", |p| {
            Ok::<_, ()>(if *p == good {
                Some(b"let a = 1\n".to_vec())
            } else {
                None
            })
        })
        .expect("read");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, good);
    }

    /// The first error of the read ends the search.
    #[test]
    fn places_stop_at_a_read_error() {
        let got = places(&many(3), "id", |_| Err::<Option<Vec<u8>>, _>("gone"));
        assert_eq!(got, Err("gone"));
    }

    /// 1,048,576 bytes are taken, 1,048,577 skipped.
    #[test]
    fn place_size_bound_is_inclusive() {
        assert!(accepted(&vec![b'a'; 1_048_576]).is_some());
        assert!(accepted(&vec![b'a'; 1_048_577]).is_none());
    }

    /// A file holding a suppression anywhere is skipped.
    #[test]
    fn places_skip_suppressed_files() {
        for text in [
            "// @ts-nocheck\nexport {}\n",
            "/* eslint-disable */\nlet a = 1\n",
            "let a = 1 // biome-ignore lint: x\n",
            "// @ts-ignore\nf()\n",
            "// @ts-expect-error\nf()\n",
            "/* oxlint-disable */\n",
            "/* eslint-disable-next-line no-console */\n",
        ] {
            assert_eq!(accepted(text.as_bytes()), None, "{text}");
        }
        assert_eq!(accepted(b"let a = 1\n"), Some("let a = 1\n"));
    }

    /// A spaced or look-alike directive word is no directive to the
    /// tools either, so the file stays a place: at worst a blind place,
    /// which can only refuse a check. A fullwidth slash in front of the
    /// plain word still holds its bytes, so the byte match skips that
    /// file (conservative: one place fewer, never a blind one more).
    #[test]
    fn look_alike_directive_is_not_skipped() {
        for text in [
            "/* eslint - disable */\n",
            "// @ts-no\u{200d}check\n",
            "// @TS-NOCHECK\n",
            "// biome ignore\n",
        ] {
            assert_eq!(accepted(text.as_bytes()), Some(text), "{text}");
        }
        let fullwidth = "\u{ff0f}\u{ff0f} @ts-nocheck\n";
        assert_eq!(accepted(fullwidth.as_bytes()), None);
    }

    /// A file that is not UTF-8 is skipped, not converted.
    #[test]
    fn non_utf8_file_is_not_a_place() {
        assert_eq!(accepted(b"let a = '\xff';\n"), None);
        let files = many(1);
        let got = places(&files, "id", |_| Ok::<_, ()>(Some(b"\xc3\x28".to_vec())));
        assert_eq!(got, Ok(Vec::new()));
    }

    /// The type plant in a style: LF or CRLF, with or without `;`.
    fn type_plant(line_end: &str, semicolons: bool) -> String {
        plant_text(CodeCheck::Typecheck, line_end, semicolons)
    }

    #[test]
    fn plant_on_empty_file() {
        for empty in ["", "  \n\t\n", "\n\n"] {
            let got = planted(empty, CodeCheck::Typecheck);
            assert_eq!(got, format!("{}\n", type_plant("\n", false)), "{empty:?}");
        }
    }

    #[test]
    fn plant_on_file_without_final_newline() {
        let got = planted("export const a = 1;   ", CodeCheck::Typecheck);
        let want = format!("export const a = 1;\n\n{}\n", type_plant("\n", true));
        assert_eq!(got, want);
        let got = planted("let a = 1\n\n\n  ", CodeCheck::Typecheck);
        assert_eq!(got, format!("let a = 1\n\n{}\n", type_plant("\n", false)));
    }

    #[test]
    fn plant_keeps_bom() {
        let got = planted("\u{feff}let a = 1;\n", CodeCheck::Typecheck);
        let want = format!("\u{feff}let a = 1;\n\n{}\n", type_plant("\n", true));
        assert_eq!(got, want);
    }

    #[test]
    fn plant_keeps_crlf() {
        let got = planted("let a = 1;\r\nlet b = 2;\r\n", CodeCheck::Lint);
        let want = format!(
            "let a = 1;\r\nlet b = 2;\r\n\r\n{}\r\n",
            LINT_PLANT.join("\r\n")
        );
        assert_eq!(got, want);
        assert!(
            !got.replace("\r\n", "").contains('\n'),
            "every line end CRLF"
        );
    }

    #[test]
    fn plant_mixed_endings_follow_first() {
        let got = planted("let a = 1\nlet b = 2\r\n", CodeCheck::Typecheck);
        let want = format!("let a = 1\nlet b = 2\n\n{}\n", type_plant("\n", false));
        assert_eq!(got, want);
        let got = planted("let a = 1\r\nlet b = 2\n", CodeCheck::Typecheck);
        let want = format!(
            "let a = 1\r\nlet b = 2\r\n\r\n{}\r\n",
            type_plant("\r\n", false)
        );
        assert_eq!(got, want);
    }

    /// No line ends in `;`: no statement of the plant does either, and it
    /// still starts a new statement after a complete last one.
    #[test]
    fn plant_follows_no_semicolon_style() {
        let got = planted("const x = 1\nexport default x\n", CodeCheck::Lint);
        let tail = got
            .strip_prefix("const x = 1\nexport default x\n\n")
            .expect("the file first");
        assert_eq!(
            tail,
            "debugger\nswitch (Math.random()) {\n  case 1:\n    break\n  case 1:\n    \
             break\n}\nconst {} = {}\n// boneli code-check probe\n"
        );
        assert!(!tail.contains(';'));
        // Every plant line starts with a keyword or an identifier, never
        // with `(`, `[`, a template or an operator that would continue
        // the statement before it, or is a line comment.
        for line in LINT_PLANT.iter().chain(TYPE_PLANT.iter()) {
            let first = line.trim_start().chars().next().expect("a line");
            assert!(
                first.is_ascii_alphabetic() || first == '}' || line.starts_with("//"),
                "{line}"
            );
        }
    }

    #[test]
    fn plant_follows_semicolon_style() {
        let got = planted("const x = 1\nexport default x;\n", CodeCheck::Lint);
        assert!(got.ends_with(&format!("\n\n{}\n", LINT_PLANT.join("\n"))));
        let got = planted("f();\n", CodeCheck::Typecheck);
        assert_eq!(got, format!("f();\n\n{}\n", type_plant("\n", true)));
    }

    /// The two plants add the same bytes and the same lines to a file in
    /// every style `planted` writes, so growth alone cannot tell pod L
    /// from pod T (ADR-079, D2); the padding is the last line's comment.
    #[test]
    fn plants_are_equal_in_size_in_every_style() {
        for line_end in ["\n", "\r\n"] {
            for semicolons in [true, false] {
                let lint = plant_text(CodeCheck::Lint, line_end, semicolons);
                let typecheck = plant_text(CodeCheck::Typecheck, line_end, semicolons);
                assert_eq!(lint.len(), typecheck.len(), "{line_end:?} {semicolons}");
                assert_eq!(
                    lint.matches('\n').count(),
                    typecheck.matches('\n').count(),
                    "{line_end:?} {semicolons}"
                );
                for text in [&lint, &typecheck] {
                    let last = text.rsplit(line_end).next().expect("a last line");
                    assert!(last.starts_with(PLANT_COMMENT), "{last:?}");
                }
            }
        }
        for base in ["", "a;\n", "a\n", "a;\r\n", "a\r\n", "\u{feff}x\n\n"] {
            let lint = planted(base, CodeCheck::Lint);
            let typecheck = planted(base, CodeCheck::Typecheck);
            assert_eq!(lint.len(), typecheck.len(), "{base:?}");
            assert_eq!(lint.lines().count(), typecheck.lines().count(), "{base:?}");
        }
    }

    /// The plant is found in what `planted` wrote, in every style, and
    /// one plant is never taken for the other.
    #[test]
    fn plants_are_recognised_in_every_style() {
        for base in ["", "a;\n", "a\n", "a;\r\n", "a\r\n"] {
            for check in [CodeCheck::Lint, CodeCheck::Typecheck] {
                let got = planted(base, check);
                assert!(holds_plant(got.as_bytes(), check), "{base:?} {check}");
                let other = match check {
                    CodeCheck::Lint => CodeCheck::Typecheck,
                    CodeCheck::Typecheck => CodeCheck::Lint,
                };
                assert!(!holds_plant(got.as_bytes(), other), "{base:?} {check}");
            }
        }
        assert!(!holds_plant(b"debugger\n", CodeCheck::Lint));
        assert!(!holds_plant(b"Math.max(1)\n", CodeCheck::Typecheck));
        assert_eq!(CodeCheck::Lint.to_string(), "lint");
    }
}
