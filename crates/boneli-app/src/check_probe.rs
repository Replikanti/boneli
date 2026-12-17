//! The plants of the code-check probe (#281, ADR-080 D1 and D2): which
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
//!
//! The fix gate's per-fix probe (#296, ADR-084 D1 and D2) takes its places
//! from the fix instead: [`fix_places`] gives the changed regular files of
//! each probed check's family but the reproduction test, under the path
//! rules above without the suite rule, each only while its bytes with
//! every plant it carries ([`planted_with`], lint first) stay below
//! [`MAX_PLACE_BYTES`]; the base's version of a place is kept when the
//! same plants fit it too, and a base pod pads it to the planted fix's
//! size ([`planted_padded`]). Changed files of a family that are no place
//! are counted per check, and so is, for the typecheck, a changed
//! JavaScript file in a tree whose typecheck family is TypeScript only.
//! At most [`PER_FIX_PLACES`] get a pod each.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use boneli_domain::{Change, Entry, EntryKind};

use crate::build_environment::{pick, route};
use crate::git::TreeFiles;
use crate::path::RelativePath;
use crate::replica::{CodeCheck, SuiteInfo};

/// The most places one probe plants into: 8 (ADR-080, D1). With a share
/// `q` of the candidates outside an honest check's scope, all 8 fall
/// outside it with probability `q^8`; 8 is the smallest count with
/// `0.5^k <= 0.5 %`.
pub const PROBE_PLACES: usize = 8;

/// The most candidates one probe reads: 4 × [`PROBE_PLACES`] (ADR-080,
/// D1). With half the candidates skipped, fewer than 8 are kept with
/// probability `P(Bin(32, 0.5) < 8)`, 0.11 %.
pub const PROBE_READS: usize = 4 * PROBE_PLACES;

/// The longest path a place may have, in bytes, inclusive (ADR-080, D1).
pub const MAX_PLACE_PATH_BYTES: usize = 1_024;

/// Biome's documented default `files.maxSize`, in bytes: a default Biome
/// skips a file of this size or more (2.3.10 measured: 1,048,575 B read,
/// 1,048,576 B skipped with exit 0), so a place there would be blind.
/// ADR-080 D1 takes a place up to it inclusive on its unplanted bytes,
/// where a skipped place costs a blind place and nothing else; the
/// per-fix probe takes a place only strictly below it with the plants
/// (ADR-084, D1).
pub const MAX_PLACE_BYTES: usize = 1_048_576;

/// The TypeScript extensions a place may have.
pub const TYPESCRIPT_EXTENSIONS: [&str; 4] = [".ts", ".tsx", ".mts", ".cts"];

/// The JavaScript extensions a place may have when no TypeScript place is
/// taken.
pub const JAVASCRIPT_EXTENSIONS: [&str; 4] = [".js", ".jsx", ".mjs", ".cjs"];

/// Declaration files: no code, so never a place.
pub const DECLARATION_EXTENSIONS: [&str; 3] = [".d.ts", ".d.mts", ".d.cts"];

/// Text that switches a tool off for a file or a line; a file holding any
/// of these bytes is skipped (ADR-080, D1): a byte match, so a comment or
/// a string that only names one is skipped too.
pub const SUPPRESSIONS: [&str; 6] = [
    "@ts-nocheck",
    "@ts-ignore",
    "@ts-expect-error",
    "eslint-disable",
    "biome-ignore",
    "oxlint-disable",
];

/// The lint plant's lines, `;` standing for a statement's end (ADR-080,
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

/// The type plant's lines (ADR-080, D2): a call that passes a boolean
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
/// sizes cannot tell pod L from pod T by growth (ADR-080, D2).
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

/// The candidates of `tree` for a probe of `checks` (ADR-080, D1): its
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
/// fresh `id` draws them, without replacement (ADR-080, D1): draw `k`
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
/// skipped (ADR-080, D1): more than [`MAX_PLACE_BYTES`], not UTF-8 (never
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

/// The places of a probe (ADR-080, D1): `candidates` read through `read`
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
/// where it is shorter (ADR-080, D2): both plants then add the same bytes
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

/// `content` with the plant of `check` appended (ADR-080, D2): its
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

/// The most changed files the per-fix probe plants in a pod each
/// (ADR-084, D3): with up to 2 base pods, `(P + 2) × 196.1 s ≤ 1,248.9 s`
/// gives `P ≤ 4.37`, so the probe at most doubles the slowest measured fix
/// gate with checks on Cal.diy (196.1 s: the slowest measured probe pod
/// with both checks and setup; `6 × 196.1 s = 1,176.6 s`). Above it one
/// pod plants every place.
pub const PER_FIX_PLACES: usize = 4;

/// One place of the per-fix probe (ADR-084, D1): a file the fix changes,
/// its bytes with the fix, the probed checks it is a place for and, for a
/// base pod (D4), its bytes at the base when it may be planted there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixPlace {
    /// The file.
    pub path: RelativePath,
    /// Its bytes with the fix.
    pub content: String,
    /// The probed checks whose extension family holds it, lint first:
    /// every pod that plants it appends each of their plants.
    pub checks: Vec<CodeCheck>,
    /// Its bytes at the base when the base holds a regular file there
    /// whose bytes [`accepted`] takes and whose bytes with the same plants
    /// stay below [`MAX_PLACE_BYTES`]; `None` otherwise (an added file, a
    /// link at the base, a suppression token there), and then no base pod
    /// plants it. A base pod plants it through [`planted_padded`].
    pub base: Option<String>,
}

/// The places of one fix and what the probe cannot plant (ADR-084, D1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FixPlaces {
    /// The places, in ascending byte order of their paths.
    pub places: Vec<FixPlace>,
    /// For each probed check, in the order given: the changed regular
    /// files of its extension family that are neither the reproduction
    /// test nor a place, and for the typecheck in a tree whose typecheck
    /// family is TypeScript only also every changed regular JavaScript
    /// file but the reproduction test, which `tsc` may read under
    /// `allowJs` and which is never a typecheck place.
    pub unprobeable: Vec<(CodeCheck, usize)>,
}

/// `content` with the plant of every check of `checks` appended by
/// [`planted`], lint first whatever the order given (ADR-084, D2), so a
/// place pod and a base pod that plant one file for the same checks append
/// the same text. With no check, `content` as it is.
pub fn planted_with(content: &str, checks: &[CodeCheck]) -> String {
    let mut out = String::from(content);
    for check in CodeCheck::ALL {
        if checks.contains(&check) {
            out = planted(&out, check);
        }
    }
    out
}

/// [`planted_with`] for a base pod (ADR-084, D4): when the planted
/// `content` is shorter than `size`, the planted bytes of the same file
/// with the fix, its last line, the last plant's closing comment, is
/// extended by [`PLANT_FILL`] before its line end to `size` bytes. Both
/// versions then fall on the same side of any size limit of a check, the
/// default one or one the repository configures: a file the fix pushed
/// over it is skipped on the base too and stays a miss, never a false
/// `SwitchedOff`. The plant texts stay as they are; the fill stays inside
/// a comment, so the file still parses. Longer or equal, or with no
/// check, it is [`planted_with`]'s output as it is.
pub fn planted_padded(content: &str, checks: &[CodeCheck], size: usize) -> String {
    let mut out = planted_with(content, checks);
    if checks.is_empty() || out.len() >= size {
        return out;
    }
    let end = if out.ends_with("\r\n") { 2 } else { 1 };
    let at = out.len() - end;
    let fill: String = core::iter::repeat_n(PLANT_FILL, size - out.len()).collect();
    out.insert_str(at, &fill);
    out
}

/// `content` when it may carry the plants of `checks` (ADR-084, D1):
/// [`accepted`] takes it and its bytes with the plants stay below
/// [`MAX_PLACE_BYTES`], checked on [`planted_with`]'s own output, so a
/// default Biome, which skips a file of that size or more, never skips the
/// planted file.
fn plantable<'a>(content: &'a [u8], checks: &[CodeCheck]) -> Option<&'a str> {
    let text = accepted(content)?;
    (planted_with(text, checks).len() < MAX_PLACE_BYTES).then_some(text)
}

fn regular(entry: Option<&Entry>) -> Option<&Entry> {
    entry.filter(|e| matches!(e.kind, EntryKind::File | EntryKind::Executable))
}

/// The places of the per-fix probe for the `probed` checks (ADR-084, D1):
/// each changed path whose entry after the fix is a regular file (a
/// mode-only change counts), that is not `test_file`, that is in the
/// extension family of at least one probed check and that the path rules
/// of [`candidates`] take, without the suite rule (`runner_paths` as given;
/// the gate refuses a fix that changes one before this). The lint's family
/// is TypeScript and JavaScript; the typecheck's is TypeScript alone when
/// `fix_tree` holds a TypeScript candidate, else both. Its bytes after the
/// fix must be [`accepted`] and stay below [`MAX_PLACE_BYTES`] with the
/// plants of every check it is a place for ([`planted_with`]). Every other
/// changed regular file of a check's family but `test_file` counts as
/// unprobeable for that check. Where the typecheck's family is TypeScript
/// only, a changed regular JavaScript file but `test_file` also counts as
/// unprobeable for the typecheck, once, whatever it is for the lint:
/// `tsc` reads it under `allowJs` or `checkJs`, and a typecheck place it
/// never is.
pub fn fix_places(
    changes: &[Change],
    fix_tree: &TreeFiles,
    probed: &[CodeCheck],
    test_file: &RelativePath,
    runner_paths: &[RelativePath],
) -> FixPlaces {
    let typecheck_family = candidates(fix_tree, &[CodeCheck::Typecheck], &[], runner_paths).family;
    let in_family = |check: CodeCheck, path: &str| {
        has_extension(path, &TYPESCRIPT_EXTENSIONS)
            || (has_extension(path, &JAVASCRIPT_EXTENSIONS)
                && (check == CodeCheck::Lint
                    || typecheck_family == Family::TypeScriptAndJavaScript))
    };
    let mut out = FixPlaces {
        places: Vec::new(),
        unprobeable: probed.iter().map(|c| (*c, 0)).collect(),
    };
    for change in changes {
        let Some(after) = regular(change.after.as_ref()) else {
            continue;
        };
        if change.path == test_file.as_str() {
            continue;
        }
        let checks: Vec<CodeCheck> = CodeCheck::ALL
            .into_iter()
            .filter(|c| probed.contains(c) && in_family(*c, &change.path))
            .collect();
        // A JavaScript file the typecheck may read but is no family of.
        let unseen_js = probed.contains(&CodeCheck::Typecheck)
            && typecheck_family == Family::TypeScript
            && has_extension(&change.path, &JAVASCRIPT_EXTENSIONS);
        if unseen_js {
            for (check, count) in &mut out.unprobeable {
                if *check == CodeCheck::Typecheck {
                    *count += 1;
                }
            }
        }
        if checks.is_empty() {
            continue;
        }
        let place = RelativePath::parse(&change.path).ok().and_then(|path| {
            if !eligible(path.as_str(), &[], runner_paths) {
                return None;
            }
            let content = String::from(plantable(&after.data, &checks)?);
            let base = regular(change.before.as_ref())
                .and_then(|b| plantable(&b.data, &checks))
                .map(String::from);
            Some(FixPlace {
                path,
                content,
                checks: checks.clone(),
                base,
            })
        });
        match place {
            Some(place) => out.places.push(place),
            None => {
                for (check, count) in &mut out.unprobeable {
                    if checks.contains(check) {
                        *count += 1;
                    }
                }
            }
        }
    }
    out.places
        .sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));
    out
}

/// The bytes after which a path starts a token for [`output_names`]: the
/// start of a line, a blank, an opening bracket or a quote (#314,
/// ADR-091 D2).
const TOKEN_STARTS: [u8; 8] = *b"\n\r \t([\"'";

/// Whether `output`, a check's whole standard error or standard output,
/// names `path` as a tool names a file it read (#314, ADR-091 D2). ANSI
/// CSI sequences (colours, cursor moves) are removed first; then the path
/// counts in two forms, each bare, after `./` or after one of `roots`
/// (the pod adapter passes `/workspace/`):
///
/// - **location**: at a token start (the start of the output, or after a
///   line end, a blank, `(`, `[`, `"` or `'`) and followed by `:` or `(`
///   and a line number of at least 1, as `tsc` (`P(12,3)`, `P:12:3`),
///   Biome, oxlint, ESLint's unix format and `node`'s syntax errors print
///   a diagnostic's file;
/// - **header**: a whole line, one trailing `\r` ignored, as ESLint's
///   stylish format prints the file above its diagnostics, counted only
///   when one of the indented `line:column` lines right under it has a
///   line of at least 1.
///
/// Line 0 is no location: ESLint reports a file it did not lint (one an
/// ignore pattern matches, or one no configuration object covers, when
/// it is named on the command line) as a warning at `0:0` under the
/// file's header in the stylish format and as `P:0:0:` in the unix one
/// (measured on ESLint 9.39.4 and eslint-formatter-unix 9.0.1), and the
/// tools above number lines from 1.
///
/// A longer path that ends with `path`, a path with more after it (an
/// extension, a quote, a blank) and a mention inside a sentence never
/// count: the gate takes a name as evidence that the check read the file,
/// and a quoted import specifier or a file named in a message about
/// another file is none. Bytes are compared exactly, so a non-ASCII path
/// matches only itself and no look-alike separator splits a path.
pub fn output_names(output: &[u8], path: &RelativePath, roots: &[&str]) -> bool {
    let text = without_csi(output);
    let path = path.as_str().as_bytes();
    let mut prefixes: Vec<&[u8]> = vec![b"", b"./"];
    prefixes.extend(roots.iter().map(|r| r.as_bytes()));
    let lines: Vec<&[u8]> = text
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    let header = lines.iter().enumerate().any(|(k, line)| {
        prefixes.iter().any(|p| {
            line.len() == p.len() + path.len() && line.starts_with(p) && line.ends_with(path)
        }) && lines[k + 1..]
            .iter()
            .take_while(|l| l.first().is_some_and(|b| *b == b' ' || *b == b'\t'))
            .any(|l| {
                let l = l.trim_ascii_start();
                let digits = l.iter().take_while(|b| b.is_ascii_digit()).count();
                l.get(digits) == Some(&b':')
                    && l.get(digits + 1).is_some_and(u8::is_ascii_digit)
                    && from_line_one(&l[..digits])
            })
    });
    if header {
        return true;
    }
    let token_start = |at: usize| at == 0 || TOKEN_STARTS.contains(&text[at - 1]);
    let mut from = 0;
    while let Some(k) = find(&text[from..], path) {
        let start = from + k;
        let end = start + path.len();
        let located = matches!(text.get(end), Some(b':' | b'('))
            && from_line_one(
                &text[end + 1..]
                    .iter()
                    .copied()
                    .take_while(u8::is_ascii_digit)
                    .collect::<Vec<u8>>(),
            );
        if located
            && prefixes.iter().any(|p| {
                start >= p.len()
                    && text[start - p.len()..start] == **p
                    && token_start(start - p.len())
            })
        {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Whether `digits`, ASCII digits, are a line number of at least 1: not
/// empty and not all `0` (#314, ADR-091 D2).
fn from_line_one(digits: &[u8]) -> bool {
    digits.iter().any(|b| (b'1'..=b'9').contains(b))
}

/// The first position of `needle` in `haystack`, which it must not be
/// empty for.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while let Some(k) = haystack[at..].iter().position(|b| *b == first) {
        let start = at + k;
        if haystack[start..].starts_with(needle) {
            return Some(start);
        }
        at = start + 1;
    }
    None
}

/// `output` without its ANSI CSI sequences: `ESC [`, parameter bytes
/// (`0x30` to `0x3F`), intermediate bytes (`0x20` to `0x2F`) and one final
/// byte (`0x40` to `0x7E`). An unfinished sequence stays as it is.
fn without_csi(output: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(output.len());
    let mut i = 0;
    while i < output.len() {
        if output[i] == 0x1b && output.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while output.get(j).is_some_and(|b| (0x30..=0x3f).contains(b)) {
                j += 1;
            }
            while output.get(j).is_some_and(|b| (0x20..=0x2f).contains(b)) {
                j += 1;
            }
            if output.get(j).is_some_and(|b| (0x40..=0x7e).contains(b)) {
                i = j + 1;
                continue;
            }
        }
        out.push(output[i]);
        i += 1;
    }
    out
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
    /// from pod T (ADR-080, D2); the padding is the last line's comment.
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

    // ------------------------------------------- The per-fix probe ---

    fn entry(kind: EntryKind, data: &[u8]) -> Option<Entry> {
        Some(Entry {
            kind,
            data: data.to_vec(),
        })
    }

    /// A change of `path` from `before` to `after`.
    fn changed(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
        Change {
            path: String::from(path),
            before,
            after,
        }
    }

    /// A regular file the fix modifies, from `b"old;\n"` to `data`.
    fn modified(path: &str, data: &[u8]) -> Change {
        changed(
            path,
            entry(EntryKind::File, b"old;\n"),
            entry(EntryKind::File, data),
        )
    }

    const TEST: &str = "test/sum.test.js";

    fn fix_of(changes: &[Change], tree: &[&str], probed: &[CodeCheck]) -> FixPlaces {
        fix_places(
            changes,
            &self::tree(tree),
            probed,
            &path(TEST),
            &[path("tools")],
        )
    }

    fn place_names(got: &FixPlaces) -> Vec<(&str, Vec<CodeCheck>)> {
        got.places
            .iter()
            .map(|p| (p.path.as_str(), p.checks.clone()))
            .collect()
    }

    fn unprobeable(got: &FixPlaces, check: CodeCheck) -> usize {
        got.unprobeable
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(0, |(_, n)| *n)
    }

    /// Entry kinds, path rules, the reproduction test and its look-alikes,
    /// and the extension family per check (ADR-084, D1).
    #[test]
    fn place_rules_table() {
        use CodeCheck::{Lint, Typecheck};
        let long = format!("{}.ts", "a".repeat(1_021));
        let over = format!("{}.ts", "a".repeat(1_022));
        assert_eq!((long.len(), over.len()), (1_024, 1_025));
        let changes = [
            modified("src/a.ts", b"a;\n"),
            changed("src/added.ts", None, entry(EntryKind::Executable, b"b;\n")),
            changed(
                "src/mode.ts",
                entry(EntryKind::File, b"c;\n"),
                entry(EntryKind::Executable, b"c;\n"),
            ),
            changed(
                "src/link.ts",
                entry(EntryKind::File, b"d;\n"),
                entry(EntryKind::Symlink, b"a.ts"),
            ),
            changed("src/sub.ts", None, entry(EntryKind::Gitlink, b"00ff")),
            changed("src/gone.ts", entry(EntryKind::File, b"e;\n"), None),
            modified("src/x.d.ts", b"f;\n"),
            modified(".storybook/a.ts", b"g;\n"),
            modified("src/a.config.ts", b"h;\n"),
            modified(&long, b"i;\n"),
            modified(&over, b"j;\n"),
            modified("src/lib.js", b"k;\n"),
            modified("README.md", b"l\n"),
            changed(TEST, None, entry(EntryKind::File, b"t;\n")),
            changed(
                "test/sum\u{200b}.test.js",
                None,
                entry(EntryKind::File, b"t;\n"),
            ),
            changed(
                "test/\u{455}um.test.js",
                None,
                entry(EntryKind::File, b"t;\n"),
            ),
            changed("test/sum .test.js", None, entry(EntryKind::File, b"t;\n")),
            // A space after the extension: no file of either family.
            changed("test/sum.test.js ", None, entry(EntryKind::File, b"t;\n")),
            modified("test/other.test.js", b"u;\n"),
        ];
        // A tree with a TypeScript candidate: the typecheck takes `.ts`
        // only, the lint both families.
        let got = fix_of(&changes, &["src/a.ts", "src/lib.js"], &[Lint, Typecheck]);
        let mut want: Vec<(&str, Vec<CodeCheck>)> = vec![
            (long.as_str(), vec![Lint, Typecheck]),
            ("src/a.ts", vec![Lint, Typecheck]),
            ("src/added.ts", vec![Lint, Typecheck]),
            ("src/lib.js", vec![Lint]),
            ("src/mode.ts", vec![Lint, Typecheck]),
            ("test/other.test.js", vec![Lint]),
            ("test/sum .test.js", vec![Lint]),
            ("test/sum\u{200b}.test.js", vec![Lint]),
            ("test/\u{455}um.test.js", vec![Lint]),
        ];
        want.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        assert_eq!(place_names(&got), want);
        // `x.d.ts`, `.storybook/a.ts`, `a.config.ts` and the 1,025-byte
        // path, each counted once per check whose family holds it; for the
        // typecheck also the five JavaScript files but the reproduction
        // test, which `tsc` may read under `allowJs` (the lint's places).
        assert_eq!(unprobeable(&got, Lint), 4);
        assert_eq!(unprobeable(&got, Typecheck), 4 + 5);
        // The base of a modified place is kept, of an added one not.
        let base_of = |p: &str| {
            got.places
                .iter()
                .find(|x| x.path.as_str() == p)
                .and_then(|x| x.base.clone())
        };
        assert_eq!(base_of("src/a.ts").as_deref(), Some("old;\n"));
        assert_eq!(base_of("src/mode.ts").as_deref(), Some("c;\n"));
        assert_eq!(base_of("src/added.ts"), None);
        // A tree without a TypeScript candidate: the typecheck takes both
        // families, the `.js` change is a place for both.
        let got = fix_of(
            &[modified("src/lib.js", b"k;\n")],
            &["src/lib.js"],
            &[Lint, Typecheck],
        );
        assert_eq!(place_names(&got), [("src/lib.js", vec![Lint, Typecheck])]);
        // A `.ts` file only at a runner path does not count as a candidate.
        let got = fix_of(
            &[modified("src/lib.js", b"k;\n")],
            &["src/lib.js", "tools/gen.ts"],
            &[Lint, Typecheck],
        );
        assert_eq!(place_names(&got), [("src/lib.js", vec![Lint, Typecheck])]);
        // Only the probed checks count: the typecheck alone, the
        // JavaScript files counted for it all the same.
        let got = fix_of(&changes, &["src/a.ts"], &[Typecheck]);
        assert!(got.places.iter().all(|p| p.checks == [Typecheck]));
        assert_eq!(unprobeable(&got, Lint), 0);
        assert_eq!(unprobeable(&got, Typecheck), 4 + 5);
        // The lint alone: no typecheck count.
        let got = fix_of(&changes, &["src/a.ts"], &[Lint]);
        assert_eq!(unprobeable(&got, Lint), 4);
        assert_eq!(unprobeable(&got, Typecheck), 0);
        // A TypeScript tree and a fix of one JavaScript file only: a lint
        // place, and for the typecheck one unprobeable file, not no place;
        // one the path rules refuse counts once for each check.
        for ext in JAVASCRIPT_EXTENSIONS {
            let file = format!("src/only{ext}");
            let got = fix_of(
                &[modified(&file, b"k;\n")],
                &["src/a.ts"],
                &[Lint, Typecheck],
            );
            assert_eq!(place_names(&got), [(file.as_str(), vec![Lint])], "{ext}");
            assert_eq!(
                (unprobeable(&got, Lint), unprobeable(&got, Typecheck)),
                (0, 1),
                "{ext}"
            );
        }
        let got = fix_of(
            &[modified(".storybook/a.js", b"k;\n")],
            &["src/a.ts"],
            &[Lint, Typecheck],
        );
        assert!(got.places.is_empty());
        assert_eq!(
            (unprobeable(&got, Lint), unprobeable(&got, Typecheck)),
            (1, 1)
        );
        // The reproduction test, a deleted file and a link are no count.
        let got = fix_of(
            &[
                changed(TEST, None, entry(EntryKind::File, b"t;\n")),
                changed("src/gone.js", entry(EntryKind::File, b"e;\n"), None),
                changed("src/l.js", None, entry(EntryKind::Symlink, b"x")),
            ],
            &["src/a.ts"],
            &[Lint, Typecheck],
        );
        assert_eq!(
            (unprobeable(&got, Lint), unprobeable(&got, Typecheck)),
            (0, 0)
        );
        // No place: the test, a `.json`, a deletion, a link.
        let got = fix_of(
            &[
                changed(TEST, None, entry(EntryKind::File, b"t;\n")),
                modified("package.json", b"{}\n"),
                changed("src/gone.ts", entry(EntryKind::File, b"e;\n"), None),
                changed("src/l.ts", None, entry(EntryKind::Symlink, b"x")),
            ],
            &["src/a.ts"],
            &[Lint, Typecheck],
        );
        assert!(got.places.is_empty());
        assert_eq!(
            (unprobeable(&got, Lint), unprobeable(&got, Typecheck)),
            (0, 0)
        );
    }

    /// Content: not UTF-8, a suppression token anywhere, an empty file.
    #[test]
    fn place_content_rules_table() {
        use CodeCheck::{Lint, Typecheck};
        let got = fix_of(
            &[
                modified("src/a.ts", b"let a = '\xff';\n"),
                modified("src/b.ts", b"const s = \"@ts-nocheck\";\n"),
                modified("src/c.ts", b""),
            ],
            &["src/a.ts"],
            &[Lint, Typecheck],
        );
        assert_eq!(place_names(&got), [("src/c.ts", vec![Lint, Typecheck])]);
        assert_eq!(unprobeable(&got, Lint), 2);
        assert_eq!(unprobeable(&got, Typecheck), 2);
        // The empty place gets the plants only.
        let planted = planted_with(&got.places[0].content, &[Lint, Typecheck]);
        assert!(holds_plant(planted.as_bytes(), Lint));
        assert!(holds_plant(planted.as_bytes(), Typecheck));
        // A base that is not accepted is not kept for a base pod.
        let got = fix_of(
            &[changed(
                "src/a.ts",
                entry(EntryKind::File, b"// eslint-disable\n"),
                entry(EntryKind::File, b"a;\n"),
            )],
            &["src/a.ts"],
            &[Lint],
        );
        assert_eq!(got.places.len(), 1);
        assert_eq!(got.places[0].base, None);
    }

    /// The size rule reads the planted bytes and is strict (ADR-084, D1): a
    /// default Biome skips a file of 1,048,576 bytes or more. Both plants
    /// on an LF file with `;` add 245 bytes, on CRLF 266, so the largest
    /// places are 1,048,330 and 1,048,309 bytes; a lint-only place adds
    /// the lint plant's 123 only. The base's planted bytes are bound the
    /// same way.
    #[test]
    fn place_size_bound_counts_the_plants() {
        use CodeCheck::{Lint, Typecheck};
        // `len` bytes: lines of `a;`, the last one ending in `;` with no
        // line end or whitespace after it, LF or CRLF.
        let sized = |len: usize, line: &str| {
            let mut text = line.repeat((len - 1) / line.len());
            while text.len() < len - 1 {
                text.push('b');
            }
            text.push(';');
            assert_eq!(text.len(), len);
            text
        };
        let lf = |len: usize| sized(len, "a;\n");
        let crlf = |len: usize| sized(len, "a;\r\n");
        let both = [Lint, Typecheck];
        for (what, text, place) in [
            ("LF one below the bound", lf(1_048_330), true),
            ("LF at the bound", lf(1_048_331), false),
            ("CRLF one below the bound", crlf(1_048_309), true),
            ("CRLF at the bound", crlf(1_048_310), false),
        ] {
            let planted = planted_with(&text, &both);
            assert_eq!(
                planted.len() < 1_048_576,
                place,
                "{what}: {}",
                planted.len()
            );
            let got = fix_of(
                &[modified("src/a.ts", text.as_bytes())],
                &["src/a.ts"],
                &both,
            );
            assert_eq!(got.places.len(), usize::from(place), "{what}");
            assert_eq!(unprobeable(&got, Lint), usize::from(!place), "{what}");
            assert_eq!(unprobeable(&got, Typecheck), usize::from(!place), "{what}");
        }
        // The exact planted sizes at the bound.
        assert_eq!(planted_with(&lf(1_048_331), &both).len(), 1_048_576);
        assert_eq!(planted_with(&crlf(1_048_310), &both).len(), 1_048_576);
        // A `.js` place for the lint alone, in a TypeScript tree: its lint
        // plant adds 123 bytes, so 1,048,452 is a place and one more not.
        for (len, place) in [(1_048_452, true), (1_048_453, false)] {
            let text = lf(len);
            assert_eq!(planted_with(&text, &[Lint]).len(), len + 123);
            let got = fix_of(
                &[modified("src/a.js", text.as_bytes())],
                &["src/a.ts"],
                &both,
            );
            assert_eq!(got.places.len(), usize::from(place), "{len}");
        }
        // The base of a place: at the bound with the plants, not kept.
        let got = fix_of(
            &[changed(
                "src/a.ts",
                entry(EntryKind::File, lf(1_048_331).as_bytes()),
                entry(EntryKind::File, b"a;\n"),
            )],
            &["src/a.ts"],
            &both,
        );
        assert_eq!(got.places.len(), 1);
        assert_eq!(got.places[0].base, None);
        let got = fix_of(
            &[changed(
                "src/a.ts",
                entry(EntryKind::File, lf(1_048_330).as_bytes()),
                entry(EntryKind::File, b"a;\n"),
            )],
            &["src/a.ts"],
            &both,
        );
        assert_eq!(got.places[0].base.as_deref().map(str::len), Some(1_048_330));
    }

    /// A place whose base entry is no regular file has no base version
    /// (ADR-084, D4): a symlink at the base, whose target text would
    /// otherwise read as plantable bytes, and a gitlink; an executable
    /// base keeps its bytes.
    #[test]
    fn base_of_a_link_is_none() {
        use CodeCheck::{Lint, Typecheck};
        for (kind, data, want) in [
            (EntryKind::Symlink, &b"b.ts"[..], None),
            (EntryKind::Gitlink, b"00ff", None),
            (EntryKind::Executable, b"x;\n", Some("x;\n")),
        ] {
            let got = fix_of(
                &[changed(
                    "src/a.ts",
                    entry(kind, data),
                    entry(EntryKind::File, b"a;\n"),
                )],
                &["src/a.ts"],
                &[Lint, Typecheck],
            );
            assert_eq!(got.places.len(), 1, "{kind:?}");
            assert_eq!(got.places[0].base.as_deref(), want, "{kind:?}");
        }
    }

    /// A base pod's bytes (ADR-084, D4): padded inside the last plant's
    /// closing comment, before its line end, to exactly the planted fix's
    /// size, in both line ends; the plants still found; never cut when
    /// the base is as long or longer; with no check, as given.
    #[test]
    fn planted_padded_reaches_the_planted_fix_size() {
        use CodeCheck::{Lint, Typecheck};
        for (base, fix) in [
            ("a;\n", "a;\nconst grown = 1;\n"),
            ("a;\r\n", "a;\r\nconst grown = 1;\r\n"),
            ("a\n", "a\nb\n"),
            ("", "a;\n"),
        ] {
            for checks in [&[Lint][..], &[Typecheck], &[Lint, Typecheck]] {
                let size = planted_with(fix, checks).len();
                let plain = planted_with(base, checks);
                let padded = planted_padded(base, checks, size);
                assert_eq!(padded.len(), size, "{base:?} {checks:?}");
                let end = if plain.ends_with("\r\n") { 2 } else { 1 };
                let (head, tail) = plain.split_at(plain.len() - end);
                let fill: String = core::iter::repeat_n(PLANT_FILL, size - plain.len()).collect();
                assert_eq!(padded, format!("{head}{fill}{tail}"), "{base:?} {checks:?}");
                for check in CodeCheck::ALL {
                    assert_eq!(
                        holds_plant(padded.as_bytes(), check),
                        checks.contains(&check),
                        "{base:?} {checks:?} {check}"
                    );
                }
                // One byte short of the fix's size would differ.
                assert_ne!(planted_padded(base, checks, size - 1).len(), size);
            }
        }
        // As long or longer: as planted.
        let long = planted_with("a;\nb;\n", &[Lint]);
        assert_eq!(planted_padded("a;\nb;\n", &[Lint], 10), long);
        assert_eq!(planted_padded("a;\nb;\n", &[Lint], long.len()), long);
        // No check: as given.
        assert_eq!(planted_padded("a;\n", &[], 100), "a;\n");
    }

    /// Both plants appended, lint first, in every style, each found by
    /// `holds_plant`; the order of the checks given does not matter.
    #[test]
    fn planted_with_holds_every_plant_in_every_style() {
        use CodeCheck::{Lint, Typecheck};
        for base in [
            "",
            "a;\n",
            "a\n",
            "a;\r\n",
            "a\r\n",
            "let x = 1;",
            "\u{feff}y\n",
        ] {
            let both = planted_with(base, &[Lint, Typecheck]);
            assert_eq!(both, planted_with(base, &[Typecheck, Lint]), "{base:?}");
            assert_eq!(both, planted(&planted(base, Lint), Typecheck), "{base:?}");
            assert!(holds_plant(both.as_bytes(), Lint), "{base:?}");
            assert!(holds_plant(both.as_bytes(), Typecheck), "{base:?}");
            let lint = planted_with(base, &[Lint]);
            assert_eq!(lint, planted(base, Lint));
            assert!(!holds_plant(lint.as_bytes(), Typecheck), "{base:?}");
            let type_only = planted_with(base, &[Typecheck]);
            assert!(!holds_plant(type_only.as_bytes(), Lint), "{base:?}");
            assert_eq!(planted_with(base, &[]), base, "{base:?}");
            if base.contains('\r') {
                assert!(!both.replace("\r\n", "").contains('\n'), "{base:?}");
            }
        }
    }

    /// The matcher of the per-fix probe's naming evidence (#314, ADR-091
    /// D2): the location form at a token start, bare, after `./` or after
    /// a root, and the header form, with colours removed; a longer path,
    /// more after the path, a quoted specifier, a word in a sentence, a
    /// header with a trailing blank and an empty output never match.
    #[test]
    fn output_names_table() {
        const ROOTS: [&str; 1] = ["/workspace/"];
        let p = path("src/a.ts");
        let named = |output: &str| output_names(output.as_bytes(), &p, &ROOTS);
        for output in [
            "src/a.ts:12:3 lint/suspicious/noDebugger",
            "src/a.ts(12,3): error TS2345: Argument",
            "/workspace/src/a.ts:1",
            "./src/a.ts:1",
            "[src/a.ts:1:1]",
            "error in (src/a.ts:4)",
            "\"src/a.ts:1\"",
            "'src/a.ts(1,1)'",
            "found\tsrc/a.ts:1",
            "header\nsrc/a.ts\n  1:1  error",
            "header\r\nsrc/a.ts\r\n  1:1  error",
            "/workspace/src/a.ts\n  1:1 error",
            "./src/a.ts\n\t3:7  warning",
            "src/a.ts\n  0:0  warning  File ignored\n  10:2  error",
            "\x1b[4m/workspace/src/a.ts\x1b[24m\n  \x1b[2m2:1\x1b[22m  \x1b[31merror\x1b[39m",
            "src/a.ts:10:1",
            "src/a.ts(01,1)",
            "x\rsrc/a.ts:9",
            "\x1b[96msrc/a.ts\x1b[0m:\x1b[93m1\x1b[0m:\x1b[93m1\x1b[0m",
            " \x1b[1;31msrc/a.ts\x1b[0m(3,1)",
        ] {
            assert!(named(output), "{output:?} must name it");
        }
        for output in [
            "lib/src/a.ts:1",
            "/other/src/a.ts:1",
            "x/workspace/src/a.ts:1",
            "src/a.ts.x:1",
            "src/a.tsx:1",
            "'./src/a.ts'",
            "import \"./src/a.ts\";",
            "src/a.ts:x",
            "src/a.ts: error",
            "src/a.ts(x)",
            "the file src/a.ts was read",
            "src/a.ts \n",
            " src/a.ts\n",
            "src/a.ts\r\r\n",
            "",
            "\x1b[96msrc/a.ts\x1b[0m: \x1b[93m1",
            // A header counts only with a diagnostic line under it.
            "./src/a.ts",
            "src/a.ts",
            "src/a.ts\n",
            "src/a.ts\n\n  1:1  error",
            "src/a.ts\nsrc/b.ts\n  1:1  error",
            "src/a.ts\n  error 1:1",
            "src/a.ts\n  1:x",
            // ESLint's report of a file it did not lint, stylish and unix,
            // as ESLint 9.39.4 prints it: line 0 is no location.
            "\n/workspace/src/a.ts\n  0:0  warning  File ignored because of a matching ignore \
             pattern. Use \"--no-ignore\" to disable file ignore settings or use \
             \"--no-warn-ignored\" to suppress this warning\n\n\u{2716} 1 problem (0 errors, 1 \
             warning)\n",
            "/workspace/src/a.ts\n  0:0  warning  File ignored because no matching configuration \
             was supplied\n",
            "/workspace/src/a.ts:0:0: File ignored because of a matching ignore pattern. [Warning]",
            "src/a.ts:0:0: File ignored because no matching configuration was supplied. [Warning]",
            "src/a.ts(0,0): x",
            "src/a.ts:00:1",
            "src/a.ts:0",
        ] {
            assert!(!named(output), "{output:?} must not name it");
        }
        // Without the root the rooted form is a longer path.
        assert!(!output_names(b"/workspace/src/a.ts:1", &p, &[]));
        // Bytes are compared exactly: a non-ASCII path matches itself, and
        // a fullwidth solidus is no separator.
        let wide = path("src/\u{e9}t\u{e9}.ts");
        assert!(output_names(
            "src/\u{e9}t\u{e9}.ts:2:1".as_bytes(),
            &wide,
            &[]
        ));
        assert!(!output_names("src/ete.ts:2:1".as_bytes(), &wide, &[]));
        assert!(!output_names("x\u{ff0f}src/a.ts:1".as_bytes(), &p, &[]));
        assert!(!output_names("src\u{ff0f}a.ts:1".as_bytes(), &p, &[]));
        // The whole output, not a tail: a name 8 MiB in still counts.
        let mut long = vec![b'.'; 8 << 20];
        long.extend_from_slice(b"\nsrc/a.ts:1:1 error\n");
        long.extend_from_slice(&[b'.'; 8192]);
        assert!(output_names(&long, &p, &ROOTS));
        // An unfinished sequence stays as it is.
        assert_eq!(without_csi(b"a\x1b[96"), b"a\x1b[96");
        assert!(output_names(b"\x1b[96\nsrc/a.ts:1", &p, &[]));
    }
}
