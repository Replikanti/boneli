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
//!   line end and semicolon style, `;` where its lines tell none (ADR-102
//!   D9).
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

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use boneli_domain::{Change, Entry, EntryKind};

use crate::build_environment::{fnv, pick, route};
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

/// Whether the plants in this file end their statements in `;` (ADR-080
/// D2, amended by ADR-102 D9): when some line of the file ends in `;`
/// once its trailing whitespace is removed, and when no line ends a
/// statement without one ([`ends_bare_statement`]), so a file whose style
/// its lines cannot tell, an enum or a declaration of braces and commas
/// only, empty or comments alone, gets the formatters' default, `;`
/// (Prettier's, oxfmt's and Biome's). A file of a project without
/// semicolons tells its style by its imports and statements; one that
/// cannot (an enum alone) gets `;`, which a formatter-aware lint of such
/// a project reports (ADR-102, known limit).
fn takes_semicolons(content: &str) -> bool {
    let mut bare = false;
    let mut in_comment = false;
    for line in content.split('\n') {
        let line = line.trim_end();
        if line.ends_with(';') {
            return true;
        }
        let start = line.trim_start();
        if in_comment {
            in_comment = !line.contains("*/");
            continue;
        }
        if let Some(rest) = start.strip_prefix("/*") {
            in_comment = !rest.contains("*/");
            continue;
        }
        bare = bare || ends_bare_statement(start);
    }
    !bare
}

/// Whether a line, its leading white space removed and outside a block
/// comment, ends a statement without `;` as a project without semicolons
/// writes it: its code before a line comment (a `//` after white space)
/// ends in an identifier or number character, `$`, `)`, `]` or a quote.
/// A comment line, a decorator line and a line that ends in `{`, `}`,
/// `,`, `(`, `[`, an operator or `;` end none. A heuristic without a
/// lexer: a ` //` inside a string cuts the line early.
fn ends_bare_statement(start: &str) -> bool {
    if start.starts_with("//") || start.starts_with('*') || start.starts_with('@') {
        return false;
    }
    let code = match start.find(" //").or_else(|| start.find("\t//")) {
        Some(at) => &start[..at],
        None => start,
    };
    code.trim_end().chars().next_back().is_some_and(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | ')' | ']' | '\'' | '"' | '`')
    })
}

/// `content` with the plant of `check` appended (ADR-080, D2): its
/// trailing whitespace removed, two line ends, the plant, one line end;
/// an empty or blank file gets the plant and one line end only. The line
/// end is CRLF when the file's first line end is, else LF; statements end
/// in `;` unless the file shows a style without them
/// (ADR-102 D9), so a formatter-aware lint finds no style
/// finding in the other pod. A UTF-8 byte order mark stays where it is.
pub fn planted(content: &str, check: CodeCheck) -> String {
    let line_end = line_end_of(content);
    let semicolons = takes_semicolons(content);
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
    /// What the base holds at its path, for a base pod (ADR-084, D4;
    /// ADR-091, D1).
    pub base: BaseSide,
}

/// What the base holds at a place's path, for a base pod (ADR-084, D4;
/// ADR-091, D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseSide {
    /// A regular file whose bytes [`accepted`] takes and whose bytes with
    /// the same plants stay below [`MAX_PLACE_BYTES`]: a base pod plants
    /// them through [`planted_padded`].
    Regular(String),
    /// Nothing, and no ancestor of the path is a file, a symlink or a
    /// gitlink at the base: the fix adds the file, and a base pod creates a
    /// file of its plants alone there ([`plant_only`]).
    Absent,
    /// Anything else (a link, a suppression token, a file too large with
    /// the plants, an added file beneath an entry of the base): no base
    /// pod plants it.
    NotPlantable,
}

impl BaseSide {
    /// The base's bytes of a [`BaseSide::Regular`] place.
    pub fn as_regular(&self) -> Option<&str> {
        match self {
            BaseSide::Regular(text) => Some(text),
            BaseSide::Absent | BaseSide::NotPlantable => None,
        }
    }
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

/// Whether an ancestor of `path` is a file, a symlink or a gitlink in
/// `tree` (its files or its other entries), so nothing can be created at
/// `path` there (ADR-091, D1).
fn under_an_entry(path: &str, tree: &TreeFiles) -> bool {
    path.match_indices('/').any(|(at, _)| {
        let ancestor = &path[..at];
        tree.files.iter().any(|f| f.as_str() == ancestor)
            || tree
                .others
                .iter()
                .any(|o| o.as_bytes() == ancestor.as_bytes())
    })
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
/// unprobeable for that check. A place's [`BaseSide`] comes from the
/// change's base entry and, for an added file, from `base_tree`: it is
/// [`BaseSide::Absent`] only when no ancestor of the path is in the base
/// tree's files or other entries (ADR-091, D1). Where the typecheck's family is TypeScript
/// only, a changed regular JavaScript file but `test_file` also counts as
/// unprobeable for the typecheck, once, whatever it is for the lint:
/// `tsc` reads it under `allowJs` or `checkJs`, and a typecheck place it
/// never is.
pub fn fix_places(
    changes: &[Change],
    fix_tree: &TreeFiles,
    base_tree: &TreeFiles,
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
            let base = match &change.before {
                None if !under_an_entry(path.as_str(), base_tree) => BaseSide::Absent,
                None => BaseSide::NotPlantable,
                Some(_) => regular(change.before.as_ref())
                    .and_then(|b| plantable(&b.data, &checks))
                    .map_or(BaseSide::NotPlantable, |t| {
                        BaseSide::Regular(String::from(t))
                    }),
            };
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

/// A base pod's file for a place the fix adds (ADR-091, D1): the plant
/// block [`planted_with`] appends to `fix_content` for `checks`, exactly,
/// in the fix file's line end and semicolon style and after its UTF-8 byte
/// order mark when it has one, with nothing of the fix's own bytes, whose
/// imports need not resolve on the base. Filled by [`PLANT_FILL`] before
/// its last line end to `size` bytes as [`planted_padded`] fills, so a size
/// limit of the check treats it as the planted fix. With no check, empty.
pub fn plant_only(fix_content: &str, checks: &[CodeCheck], size: usize) -> String {
    if checks.is_empty() {
        return String::new();
    }
    let planted = planted_with(fix_content, checks);
    let kept = fix_content.trim_end().len();
    let block = planted[kept..].trim_start_matches(['\r', '\n']);
    let mut out = String::new();
    if fix_content.starts_with('\u{feff}') {
        out.push('\u{feff}');
    }
    out.push_str(block);
    pad_to(&mut out, size);
    out
}

/// `out`, which ends in its last plant's line end, with [`PLANT_FILL`]
/// inserted before that line end until it has `size` bytes; as it is when
/// it has as many or more.
fn pad_to(out: &mut String, size: usize) {
    if out.len() >= size {
        return;
    }
    let end = if out.ends_with("\r\n") { 2 } else { 1 };
    let at = out.len() - end;
    let fill: String = core::iter::repeat_n(PLANT_FILL, size - out.len()).collect();
    out.insert_str(at, &fill);
}

/// How many unchanged importers of a changed file the per-fix probe plants,
/// each in a pod of its own (ADR-091, D4; decision C1 of #314).
pub const IMPORTER_PODS: usize = 1;

/// The most files the probe reads before and in its unchanged pods, one
/// budget in this order: the base's `package.json` files ([`Manifest`]),
/// its TypeScript configuration files and their closure ([`ModuleConfig`],
/// #347, ADR-101 D4) with the lockfiles and install settings their
/// package-name `extends` reach (#382, ADR-107 D6; a lockfile costs
/// [`lockfile_charge`] of its size), the dropped targets and the `allowJs` conduits
/// ([`dropped_pods`]), then the importer scan ([`first_importer`])
/// (ADR-091, D5): `floor((T - (cap + 2) × t_max) / r_max)`, the
/// time the doubling of the slowest Cal.diy gate leaves after the probe's
/// pods, over the slowest measured read: `floor((1,248.9 - 6 × 196.1) /
/// 0.0197)`, 72.3 s over 19.7 ms (x86_64, `replica::cal_diy`).
pub const MAX_IMPORTER_READS: usize = 3_670;

/// The bytes of a lockfile that cost one read of [`MAX_IMPORTER_READS`]
/// (#382, ADR-107 D5): `floor(r_max / (t × 2.14))`, the slowest measured
/// read of ADR-091 D5 (19.7 ms) over the slowest time per byte of a
/// lockfile read and parsed on the dev host (`t`), scaled by the ratio of
/// that read on CI to the dev-host estimate it was planned on (19.7 ms
/// over 9.2 ms): `floor(0.0197 / (47.339e-9 × 2.14))`, where `t` is
/// Cal.diy's `companion/bun.lock` (354,529 B, slowest of 20 runs
/// 16.8 ms; the shipped root lockfiles of 1,498,966 and 1,762,893 B took
/// at most 23.3 and 25.7 ns per byte).
pub const LOCKFILE_BYTES_PER_READ: usize = 194_460;

/// The largest lockfile the probe reads (#382, ADR-107 D5), inclusive:
/// the largest whole MiB whose [`lockfile_charge`] is at most 36 reads,
/// 1 % of [`MAX_IMPORTER_READS`], so a configuration that counts `k`
/// lockfiles gives up at most `k` % of the importer scan: 6 MiB costs 33
/// reads, 7 MiB would cost 38. It is 3.6 times the largest shipped
/// lockfile (Twenty's, 1,762,893 B). A larger lockfile is unreadable.
pub const MAX_LOCKFILE_BYTES: usize = 6 * 1024 * 1024;

/// What reading a lockfile of `bytes` bytes costs of
/// [`MAX_IMPORTER_READS`] (#382, ADR-107 D5): one read per
/// [`LOCKFILE_BYTES_PER_READ`] bytes or part of them, at least one.
pub fn lockfile_charge(bytes: usize) -> usize {
    bytes.div_ceil(LOCKFILE_BYTES_PER_READ).max(1)
}

/// The import specifiers of a script, lexically (ADR-091, D4): the string
/// literal after `from`, after `import(` or `require(`, and after a bare
/// `import` (a side-effect import), each keyword a whole word, blanks and
/// comments between them skipped; comments and the contents of other
/// string literals are skipped, so an import in a comment or a string is
/// none. Of a template's contents only `import(` and `require(` calls are
/// read, in its text as in its substitutions (review run 3 of PR #336). A
/// literal with a backslash or a template substitution is no specifier. No
/// parse: text a fix controls can make it read an import where JavaScript
/// has none (a quote in a regular expression, JSX text), so it
/// reads only bytes the fix does not write: a base version, where a false
/// import makes one more dropped target, and an unchanged file in the
/// importer scan, where it makes one more importer candidate. The fix's
/// own version is read by [`certain_imports`] (review run 1 of PR #336).
pub fn import_specifiers(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = find(&bytes[i + 2..], b"*/").map_or(bytes.len(), |k| i + 2 + k + 2);
            }
            b'`' => {
                let end =
                    template_end(bytes, i, false, 0).unwrap_or_else(|| string_end(bytes, i, b'`'));
                calls_in(&bytes[i..end.min(bytes.len())], &mut out);
                i = end;
            }
            quote @ (b'\'' | b'"') => {
                i = string_end(bytes, i, quote);
            }
            b if word(b) => {
                let start = i;
                while i < bytes.len() && word(bytes[i]) {
                    i += 1;
                }
                let keyword = &bytes[start..i];
                let before = &bytes[..start];
                let after_dot = before.ends_with(b".") && !before.ends_with(b"...");
                if after_dot || !matches!(keyword, b"from" | b"import" | b"require") {
                    continue;
                }
                let next = skip_trivia(bytes, i).unwrap_or(i);
                let called = keyword != b"from" && bytes.get(next) == Some(&b'(');
                if called || keyword != b"require" {
                    // The scan goes on before the literal, which it skips.
                    out.extend(broad_literal(bytes, next + usize::from(called)));
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// The specifier of the literal of any quote after the blanks and comments
/// from `at`, when one is there, closed and without a backslash or a
/// substitution, as [`import_specifiers`] reads it.
fn broad_literal(bytes: &[u8], at: usize) -> Option<String> {
    let at = skip_trivia(bytes, at)?;
    let quote = *bytes.get(at)?;
    if !matches!(quote, b'\'' | b'"' | b'`') {
        return None;
    }
    let end = string_end(bytes, at, quote);
    if end < at + 2 || bytes[end - 1] != quote {
        return None;
    }
    let inner = &bytes[at + 1..end - 1];
    if inner.contains(&b'\\') || inner.windows(2).any(|w| w == b"${") {
        return None;
    }
    core::str::from_utf8(inner).ok().map(String::from)
}

/// Adds to `out` the specifier of every `import(` and `require(` call in
/// `template`, read raw: the text around a call is a template's, where a
/// quote or a `//` opens nothing.
fn calls_in(template: &[u8], out: &mut Vec<String>) {
    for keyword in [&b"import"[..], b"require"] {
        let mut at = 0;
        while let Some(k) = find(&template[at..], keyword) {
            at += k + keyword.len();
            if let Some(open) = skip_trivia(template, at)
                && template.get(open) == Some(&b'(')
            {
                out.extend(broad_literal(template, open + 1));
            }
        }
    }
}

/// The index after the string literal that opens with `quote` at `at`:
/// past its closing quote, a backslash escaping the next byte; a `'` or
/// `"` literal also ends at a line end, as JavaScript's do. An unclosed
/// literal ends the text.
fn string_end(bytes: &[u8], at: usize, quote: u8) -> usize {
    let mut i = at + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\n' if quote != b'`' => return i,
            b if b == quote => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

/// The import specifiers of `text`, the version with the fix of the file at
/// `path`, that `tsc` loads in every program the bytes can be (ADR-091, D4;
/// review run 1 of PR #336). The fix writes these bytes, so the scan stops
/// at the first byte where a lexer without a parse may disagree with
/// JavaScript, and counts only forms whose tokens it read in full before
/// that byte. A specifier it misses makes its target a dropped target,
/// which costs a pod or makes the probe inconclusive, never a pass.
///
/// The scan reads from the start (after a UTF-8 byte order mark and a
/// `#!` first line) and stops at:
///
/// - a `/` that starts no comment (a division or a regular expression),
///   `-->` (an HTML-like comment in a script), a backslash, a byte outside
///   ASCII and a `)`, `]` or `}` with nothing open, and each of these inside
///   the code of a template's `${ }` substitution too;
/// - a template that does not close, or one nested in more than
///   [`MAX_TEMPLATE_NESTING`] substitutions (a template's text may hold
///   anything; nothing inside a template counts);
/// - a `<` (JSX text may follow) in every file but a `.ts`, `.mts` or
///   `.cts` one, where `tsc` parses no JSX and `<` is a comparison or a
///   type's bracket;
/// - a `'` or `"` literal that does not close on its line, and a `/* */`
///   comment that does not close;
/// - a line comment holding a lone CR or a U+2028 or U+2029, where
///   JavaScript ends it earlier.
///
/// Before that byte, outside comments and literals, and with no `.` or `#`
/// as the byte before (blanks and comments between them skipped), it takes
/// the specifier of:
///
/// - `import` then a literal, or `import` then a clause of ASCII words,
///   blanks, comments, `,`, `{`, `}` and `*` that is not empty, then the
///   word `from` and a literal, at bracket depth 0 (a static import);
/// - `export`, an optional word `type`, then `*` or `{` and such a clause,
///   then `from` and a literal, at bracket depth 0 (a re-export);
/// - `import`, `(`, a literal, then `)` or `,` (a dynamic import);
/// - in a JavaScript file ([`JAVASCRIPT_EXTENSIONS`]) only, `require`,
///   `(`, a literal and `)`: `tsc` loads a call of exactly that shape in a
///   JavaScript file and none in TypeScript.
///
/// Each literal is a `'` or `"` literal closed on its line with no
/// backslash; blanks and comments may stand between the tokens.
pub fn certain_imports(path: &str, text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let script = has_extension(path, &JAVASCRIPT_EXTENSIONS);
    // `tsc` parses JSX in `.tsx` and in every JavaScript file, never in a
    // `.ts`, `.mts` or `.cts` file, where `<` opens no text.
    let jsx = script || !has_extension(path, &[".ts", ".mts", ".cts"]);
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut out = Vec::new();
    let mut i = if bytes.starts_with("\u{feff}".as_bytes()) {
        3
    } else {
        0
    };
    if bytes[i..].starts_with(b"#!") {
        match line_comment_end(bytes, i) {
            Some(end) => i = end,
            None => return out,
        }
    }
    let mut depth = 0usize;
    // The last byte outside blanks and comments.
    let mut prev: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => match skip_trivia(bytes, i) {
                Some(next) if next > i => i = next,
                _ => break,
            },
            b'\'' | b'"' => match literal(bytes, i) {
                Some((_, end)) => {
                    prev = Some(b);
                    i = end;
                }
                None => break,
            },
            b'(' | b'[' | b'{' => {
                depth += 1;
                prev = Some(b);
                i += 1;
            }
            b')' | b']' | b'}' => {
                let Some(d) = depth.checked_sub(1) else {
                    break;
                };
                depth = d;
                prev = Some(b);
                i += 1;
            }
            b'`' => match template_end(bytes, i, jsx, 0) {
                Some(end) => {
                    prev = Some(b);
                    i = end;
                }
                None => break,
            },
            b'-' if bytes[i..].starts_with(b"-->") => break,
            b'<' if jsx => break,
            b'\\' => break,
            b if !b.is_ascii() => break,
            b if word(b) => {
                let start = i;
                while i < bytes.len() && word(bytes[i]) {
                    i += 1;
                }
                let keyword = &bytes[start..i];
                let member = matches!(prev, Some(b'.' | b'#'));
                prev = Some(bytes[i - 1]);
                if member {
                    continue;
                }
                let found = match keyword {
                    b"import" => {
                        let declared = if depth == 0 {
                            static_import(bytes, i)
                        } else {
                            None
                        };
                        declared.or_else(|| call_argument(bytes, i, false))
                    }
                    b"export" if depth == 0 => re_export(bytes, i),
                    b"require" if script => call_argument(bytes, i, true),
                    _ => None,
                };
                if let Some(spec) = found {
                    out.push(spec);
                }
            }
            _ => {
                prev = Some(b);
                i += 1;
            }
        }
    }
    out
}

/// The most templates [`certain_imports`] follows inside one another's
/// substitutions: a deeper one stops the scan, so a file of nested
/// templates cannot exhaust the stack.
const MAX_TEMPLATE_NESTING: usize = 16;

/// The index after the template literal at `at`, or `None` where
/// [`certain_imports`] stops: its text, a backslash escaping the next byte,
/// up to the closing backtick, each `${` substitution lexed as code by
/// [`substitution_end`] at `nesting` + 1; no closing backtick, or more than
/// [`MAX_TEMPLATE_NESTING`] templates inside one another, is `None`.
fn template_end(bytes: &[u8], at: usize, jsx: bool, nesting: usize) -> Option<usize> {
    if nesting == MAX_TEMPLATE_NESTING {
        return None;
    }
    let mut i = at + 1;
    loop {
        match *bytes.get(i)? {
            b'\\' => i += 2,
            b'`' => return Some(i + 1),
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                i = substitution_end(bytes, i + 2, jsx, nesting + 1)?;
            }
            _ => i += 1,
        }
    }
}

/// The index after the `}` that closes the template substitution whose
/// code starts at `at`, or `None` at any byte [`certain_imports`] stops at
/// in code, at the end of the text, or at a template nested too deep.
/// Nothing in a substitution counts as an import.
fn substitution_end(bytes: &[u8], at: usize, jsx: bool, nesting: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = at;
    loop {
        match *bytes.get(i)? {
            b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => {
                let next = skip_trivia(bytes, i)?;
                if next == i {
                    return None;
                }
                i = next;
            }
            b'\'' | b'"' => i = literal(bytes, i)?.1,
            b'`' => i = template_end(bytes, i, jsx, nesting)?,
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => match depth.checked_sub(1) {
                Some(d) => {
                    depth = d;
                    i += 1;
                }
                None => return Some(i + 1),
            },
            b'-' if bytes[i..].starts_with(b"-->") => return None,
            b'<' if jsx => return None,
            b'\\' => return None,
            b if !b.is_ascii() => return None,
            _ => i += 1,
        }
    }
}

/// The index after the line comment or `#!` line at `at`, at its line end,
/// or `None` when it holds a lone CR or a U+2028 or U+2029, where
/// JavaScript ends it earlier than at the LF.
fn line_comment_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    while i < bytes.len() && bytes[i] != b'\n' {
        let lone_cr = bytes[i] == b'\r' && bytes.get(i + 1) != Some(&b'\n');
        let separator = bytes[i..].starts_with(&[0xe2, 0x80, 0xa8])
            || bytes[i..].starts_with(&[0xe2, 0x80, 0xa9]);
        if lone_cr || separator {
            return None;
        }
        i += 1;
    }
    Some(i)
}

/// The index after the blanks and comments from `at`, `at` itself when
/// none start there, or `None` at a comment [`certain_imports`] stops at:
/// an unclosed `/* */` or a line comment [`line_comment_end`] refuses.
fn skip_trivia(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    loop {
        match bytes.get(i) {
            Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) => i += 1,
            Some(b'/') if bytes.get(i + 1) == Some(&b'/') => i = line_comment_end(bytes, i)?,
            Some(b'/') if bytes.get(i + 1) == Some(&b'*') => {
                i = i + 2 + find(&bytes[i + 2..], b"*/")? + 2;
            }
            _ => return Some(i),
        }
    }
}

/// The `'` or `"` literal at `at`: its text and the index after it, when it
/// closes on its line and holds no CR; its text only when it holds no
/// backslash.
fn literal(bytes: &[u8], at: usize) -> Option<(Option<&str>, usize)> {
    let quote = *bytes.get(at)?;
    let end = string_end(bytes, at, quote);
    if end < at + 2 || bytes[end - 1] != quote {
        return None;
    }
    let inner = &bytes[at + 1..end - 1];
    // A CR inside is no literal of a valid program, or one continued
    // after a backslash, which the lexer may end elsewhere.
    if inner.contains(&b'\r') {
        return None;
    }
    let text = if inner.contains(&b'\\') {
        None
    } else {
        core::str::from_utf8(inner).ok()
    };
    Some((text, end))
}

/// The specifier of a plain literal after the blanks and comments from
/// `at`, when one is there.
fn plain_literal_at(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let i = skip_trivia(bytes, at)?;
    if !matches!(bytes.get(i), Some(b'\'' | b'"')) {
        return None;
    }
    let (text, end) = literal(bytes, i)?;
    Some((String::from(text?), end))
}

/// After `import` ends at `at`: a literal, or a clause and `from` and a
/// literal ([`certain_imports`]).
fn static_import(bytes: &[u8], at: usize) -> Option<String> {
    if let Some((spec, _)) = plain_literal_at(bytes, at) {
        return Some(spec);
    }
    clause_then_from(bytes, at)
}

/// After `export` ends at `at`: an optional `type`, then `*` or `{`, a
/// clause and `from` and a literal ([`certain_imports`]).
fn re_export(bytes: &[u8], at: usize) -> Option<String> {
    let mut i = skip_trivia(bytes, at)?;
    if bytes[i..].starts_with(b"type")
        && !bytes
            .get(i + 4)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$')
    {
        i = skip_trivia(bytes, i + 4)?;
    }
    if !matches!(bytes.get(i), Some(b'*' | b'{')) {
        return None;
    }
    clause_then_from(bytes, i)
}

/// From `at`: a clause of ASCII words, blanks, comments, `,`, `{`, `}` and
/// `*` that is not empty, then the word `from` and a plain literal.
fn clause_then_from(bytes: &[u8], at: usize) -> Option<String> {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut i = at;
    let mut clause = false;
    loop {
        i = skip_trivia(bytes, i)?;
        match *bytes.get(i)? {
            b',' | b'{' | b'}' | b'*' => {
                clause = true;
                i += 1;
            }
            b if word(b) => {
                let start = i;
                while i < bytes.len() && word(bytes[i]) {
                    i += 1;
                }
                if clause
                    && &bytes[start..i] == b"from"
                    && let Some((spec, _)) = plain_literal_at(bytes, i)
                {
                    return Some(spec);
                }
                clause = true;
            }
            _ => return None,
        }
    }
}

/// After `import` or `require` ends at `at`: `(`, a plain literal and `)`,
/// or, unless `only_one`, a plain literal and `,` (an import's options),
/// as [`certain_imports`] takes a call.
fn call_argument(bytes: &[u8], at: usize, only_one: bool) -> Option<String> {
    let i = skip_trivia(bytes, at)?;
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let (spec, end) = plain_literal_at(bytes, i + 1)?;
    let close = skip_trivia(bytes, end)?;
    match bytes.get(close) {
        Some(b')') => Some(spec),
        Some(b',') if !only_one => Some(spec),
        _ => None,
    }
}

/// Whether `spec` is a relative specifier: `.`, `..`, or starting with
/// `./` or `../`.
fn relative(spec: &str) -> bool {
    spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../")
}

/// The extensions `tsc` adds to a module path, in the order it tries
/// them under `moduleResolution: bundler`, then the ones it adds only
/// for an explicit extension: TypeScript, its declarations, JavaScript.
/// Also the fix gate's code class: a file whose name ends with one of
/// them is code, every other file can carry a test's expected value
/// (ADR-108, D1).
pub const MODULE_EXTENSIONS: [&str; 11] = [
    ".ts", ".tsx", ".d.ts", ".js", ".jsx", ".mts", ".d.mts", ".cts", ".d.cts", ".mjs", ".cjs",
];

/// The TypeScript files `tsc` tries in place of a JavaScript name, in its
/// order: `./a.js` loads `a.ts`, `a.tsx` or `a.d.ts` first.
const COUNTERPARTS: [(&str, &[&str]); 4] = [
    (".js", &[".ts", ".tsx", ".d.ts"]),
    (".jsx", &[".tsx", ".d.ts"]),
    (".mjs", &[".mts", ".d.mts"]),
    (".cjs", &[".cts", ".d.cts"]),
];

/// The file names an import of the module path `stem` may load (ADR-091,
/// D4; review run 2 of PR #336), in the order `tsc` tries them under
/// `moduleResolution: bundler`: `stem` itself, the TypeScript counterparts
/// of a JavaScript name ([`COUNTERPARTS`]), `stem` with each of the
/// [`MODULE_EXTENSIONS`], then `stem/index` with each. `node10` tries the
/// folder's TypeScript and declaration names before `stem.js`, so the
/// order is a mode's and the probe uses the names as a set: whichever of
/// them `tsc` takes, it is among them.
pub fn candidate_names(stem: &str) -> Vec<String> {
    let mut names: Vec<String> = vec![String::from(stem)];
    for (js, ts) in COUNTERPARTS {
        if let Some(base) = stem.strip_suffix(js) {
            names.extend(ts.iter().map(|x| format!("{base}{x}")));
        }
    }
    names.extend(MODULE_EXTENSIONS.iter().map(|x| format!("{stem}{x}")));
    names.extend(MODULE_EXTENSIONS.iter().map(|x| format!("{stem}/index{x}")));
    names
}

/// The module paths an import may name to load `path`: those whose
/// [`candidate_names`] hold it.
fn stems_of(path: &str) -> Vec<String> {
    let mut stems: Vec<String> = vec![String::from(path)];
    for x in MODULE_EXTENSIONS {
        if let Some(stem) = path.strip_suffix(x) {
            stems.push(String::from(stem));
            if let Some(folder) = stem.strip_suffix("/index") {
                stems.push(String::from(folder));
            }
        }
    }
    for (js, ts) in COUNTERPARTS {
        for x in ts {
            if let Some(base) = path.strip_suffix(x) {
                stems.push(format!("{base}{js}"));
            }
        }
    }
    stems
}

/// The files of `base_files` an import may load where, once `added` is
/// in the tree, it may load `added` (review run 2 of PR #336): those that
/// share with it a module path ([`stems_of`]), or the last two components
/// of one, as [`resolve_specifier`] resolves an alias by a suffix of at
/// least two. Never `added` itself.
///
/// Then, through the configuration (#347, ADR-101 D1): for each `paths`
/// entry one of whose targets has `added` among the [`candidate_names`] of
/// its module path with a capture `w`, the files the key with `w` put in
/// may load otherwise, as `tsc` tries the next target, then the
/// `baseUrl`, then the packages when the first target is absent: the
/// candidate names of every other target with `w`, of the key under every
/// `baseUrl`, and what a workspace package of the key's name gives there.
/// In either order of precedence, as with the folder siblings.
fn shadowed<'f>(
    added: &str,
    base_files: &'f [RelativePath],
    manifests: &[Manifest],
    config: &ModuleConfig,
) -> Vec<&'f RelativePath> {
    fn tail(stem: &str) -> Option<(&str, &str)> {
        let (head, last) = stem.rsplit_once('/')?;
        Some((head.rsplit('/').next().unwrap_or(head), last))
    }
    let mine = stems_of(added);
    let mut out: Vec<&'f RelativePath> = base_files
        .iter()
        .filter(|f| {
            f.as_str() != added
                && stems_of(f.as_str()).iter().any(|theirs| {
                    mine.iter()
                        .any(|m| m == theirs || (tail(m).is_some() && tail(m) == tail(theirs)))
                })
        })
        .collect();
    let mut paths: Vec<String> = Vec::new();
    for (key, targets) in &config.paths {
        for (i, target) in targets.iter().enumerate() {
            let Some(pattern) = joined("", target) else {
                continue;
            };
            for star in mine.iter().filter_map(|m| capture(&pattern, m)) {
                // An empty capture leaves the `*` in every target as `tsc`
                // writes it (see `ModuleConfig::mapped`), so a file at a
                // target's literal `*` stands for the empty capture too.
                let empty = star.is_empty() || star == "*";
                let fill = if star == "*" { "" } else { star };
                for (j, other) in targets.iter().enumerate() {
                    if j != i {
                        paths.extend(joined("", &other.replacen('*', fill, 1)));
                        if empty {
                            paths.extend(joined("", other));
                        }
                    }
                }
                let spec = key.replacen('*', fill, 1);
                for base in &config.base_urls {
                    paths.extend(joined(base, &spec));
                }
                paths.extend(package_paths(&spec, manifests));
            }
        }
    }
    for path in paths.iter().filter(|p| !p.is_empty()) {
        for file in at_path(path, base_files, manifests) {
            if file.as_str() != added && !out.contains(&file) {
                out.push(file);
            }
        }
    }
    out
}

/// What `pattern`, a key or a target with at most one `*`, captures of
/// `text`: the empty string when it has no `*` and is `text`, else the
/// part of `text` between its head and its tail, which may be empty, as
/// `tsc` matches a `paths` key (#347).
fn capture<'t>(pattern: &str, text: &'t str) -> Option<&'t str> {
    match pattern.split_once('*') {
        None => (pattern == text).then_some(""),
        Some((head, tail)) => text.strip_prefix(head)?.strip_suffix(tail),
    }
}

/// Whether a change may put something at a path the base held no regular
/// file at: an added file or link, or a link or submodule made a file.
fn adds(change: &Change) -> bool {
    regular(change.before.as_ref()).is_none() && change.after.is_some()
}

/// Whether the fix adds a script or a link beneath a folder named as a
/// package scope, or such a folder as a link (ADR-091, D4; review run 2
/// of PR #336). Under a `baseUrl`, and in a `node_modules` folder, `tsc`
/// takes `apps/web/@scope/name.ts` for the import `@scope/name` before
/// the workspace package of that name. Which file that package's entry is
/// stands in its `package.json`, not in its path, so the file the fix may
/// hide has no name here and the probe is inconclusive.
pub fn takes_a_package_name(changes: &[Change]) -> bool {
    changes.iter().filter(|c| adds(c)).any(|c| {
        let link = regular(c.after.as_ref()).is_none();
        let beneath = match c.path.rsplit_once('/') {
            Some((folder, _)) if !link => folder,
            _ if link => c.path.as_str(),
            _ => return false,
        };
        (link || has_extension(&c.path, &MODULE_EXTENSIONS))
            && beneath.split('/').any(|part| part.starts_with('@'))
    })
}

/// Whether the fix adds a script or a link at a path that takes the
/// import of a workspace package without a scope (#347, ADR-101 D1):
/// `<baseUrl>/<name>`, a [`candidate_names`] of it or a path beneath it,
/// for a `baseUrl` of `config` and the `name` of a manifest that has no
/// scope, or a link at or above such a path. `tsc` tries the `baseUrl`
/// before the packages, so such a file takes the import `name` from the
/// package, whose file stands in its `package.json`; the unscoped twin of
/// [`takes_a_package_name`].
pub fn takes_a_bare_package_name(
    changes: &[Change],
    config: &ModuleConfig,
    manifests: &[Manifest],
) -> bool {
    let names: Vec<&str> = manifests
        .iter()
        .filter_map(|m| m.name.as_deref())
        .filter(|n| !n.is_empty() && !n.starts_with('@'))
        .collect();
    changes.iter().filter(|c| adds(c)).any(|c| {
        let link = regular(c.after.as_ref()).is_none();
        if !link && !has_extension(&c.path, &MODULE_EXTENSIONS) {
            return false;
        }
        config.base_urls.iter().any(|base| {
            names.iter().filter_map(|n| joined(base, n)).any(|at| {
                at_or_beneath(&c.path, &at)
                    || candidate_names(&at).contains(&c.path)
                    || (link && (c.path.is_empty() || at_or_beneath(&at, &c.path)))
            })
        })
    })
}

/// Whether the fix adds a script or a link where the base held no regular
/// file, as [`takes_a_package_name`] counts them: such a fix may take an
/// import's resolution, so the verifier reads the configuration for it
/// (#347, ADR-101 D1).
pub fn adds_a_script(changes: &[Change]) -> bool {
    changes
        .iter()
        .filter(|c| adds(c))
        .any(|c| regular(c.after.as_ref()).is_none() || has_extension(&c.path, &MODULE_EXTENSIONS))
}

/// `path` from the folder `dir`, normalised; `None` when it climbs above
/// the root, the empty path when it is the root.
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

/// The folder of `path`, empty at the root.
fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// Whether `path` is `name` or ends in `/` and it.
fn ends_in(path: &str, name: &str) -> bool {
    path.strip_suffix(name)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

/// The files of `files` that an import of `spec` in `importer` may load
/// (ADR-091, D4), in the order of `files`:
///
/// - a relative specifier (`./`, `../`, `.` or `..`) joined to the
///   importer's folder and normalised, none when it climbs above the root;
/// - an alias, `@scope/name/rest`, `~/rest` or `@/rest`, by its suffix
///   (`name/rest` or `rest`), which must have at least two components and
///   matches a file whose path is it or ends in `/` and it;
/// - a bare package name, `node:`, `file:`, an absolute path, a URL and
///   anything else resolve to none.
///
/// Each form matches the [`candidate_names`] of the path as written.
pub fn resolve_specifier<'f>(
    importer: &str,
    spec: &str,
    files: &'f [RelativePath],
) -> Vec<&'f RelativePath> {
    enum Form {
        Exact(String),
        Suffix(String),
    }
    let form = if relative(spec) {
        match joined(folder_of(importer), spec) {
            Some(path) if !path.is_empty() => Form::Exact(path),
            _ => return Vec::new(),
        }
    } else {
        let rest = if let Some(rest) = spec.strip_prefix("~/").or_else(|| spec.strip_prefix("@/")) {
            rest
        } else if let Some(scoped) = spec.strip_prefix('@') {
            match scoped.split_once('/') {
                Some((scope, rest)) if !scope.is_empty() => rest,
                _ => return Vec::new(),
            }
        } else {
            return Vec::new();
        };
        let components: Vec<&str> = rest.split('/').collect();
        if components.len() < 2
            || components
                .iter()
                .any(|c| c.is_empty() || *c == "." || *c == "..")
        {
            return Vec::new();
        }
        Form::Suffix(String::from(rest))
    };
    let stem = match &form {
        Form::Exact(s) | Form::Suffix(s) => s.as_str(),
    };
    let wanted = candidate_names(stem);
    files
        .iter()
        .filter(|f| {
            let p = f.as_str();
            wanted.iter().any(|w| match &form {
                Form::Exact(_) => p == w,
                Form::Suffix(_) => ends_in(p, w),
            })
        })
        .collect()
}

/// A tracked `package.json` of the base, as far as the probe reads it
/// (ADR-091, D4; review run 3 of PR #336).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Its folder, empty at the root.
    pub folder: String,
    /// Its `name`.
    pub name: Option<String>,
    /// What it maps, each a path in the package (`""` for its entry, at
    /// most one `*`) and a target in its folder, with the key's `*` in it:
    /// `main`, `types`, `typings`, and each string of `exports` and of
    /// `typesVersions`.
    pub maps: Vec<(String, String)>,
    /// The package names its dependency tables hold.
    pub declares: Vec<String>,
    /// Its `imports` field (#347, ADR-101 D1): each key, starting with `#`
    /// and with at most one `*`, with every string of its value, a target
    /// in its folder that may hold the key's `*`.
    pub imports: Vec<(String, String)>,
    /// Its `tsconfig` field, when a string (review run 1 of PR #367): the
    /// file a configuration `extends` of the bare package name reads,
    /// ahead of `tsconfig.json` (`tsc` 5.9.3, a configuration lookup).
    pub tsconfig: Option<String>,
    /// Its `exports` field as a configuration `extends` reads it (review
    /// run 2 of PR #367), `None` when it has none: each key as written
    /// (`.`, `./<path>`, with at most one `*` or ending in `/`) with every
    /// string of its value, under every condition and alternative. An
    /// `exports` without keys that start with `.` stands under `.`; one
    /// that mixes both kinds gives `.` its `.` value only, as `tsc` reads it.
    pub exports: Option<Vec<(String, String)>>,
    /// It has a `typesVersions` field, which `tsc` applies to a package
    /// subpath without `exports`.
    pub types_versions: bool,
    /// The names its dependency tables declare with a registry range (a
    /// semver range or a dist-tag), which an install takes from the
    /// registry (review run 3 of PR #367): the only names a configuration
    /// `extends` may take from outside the tree.
    pub registry: Vec<String>,
    /// The names its dependency tables declare `workspace:` with a range
    /// alone, which an install links to the workspace package of that
    /// name.
    pub workspace: Vec<String>,
    /// The names its dependency tables declare in any other form (`file:`,
    /// `link:`, `portal:`, a `workspace:` alias, an `npm:` alias, a git or
    /// tarball URL, a path, a value that is no string): an install may
    /// link such a name to a folder of the tree.
    pub aliased: Vec<String>,
    /// The keys of its `overrides` (nested keys included), `resolutions`,
    /// `pnpm.overrides` and `pnpm.patchedDependencies`, as written: an
    /// install may give a name they hold another source.
    pub overrides: Vec<String>,
    /// It was read whole. One that was not may name any package, so no
    /// package counts as external then.
    pub readable: bool,
    /// Its `workspaces` patterns (#382, ADR-107 D1): the array of strings,
    /// or the one under `workspaces.packages`; `None` for any other value
    /// or none. A bun lockfile in a member folder they match is not
    /// counted, since bun installs a member from its workspace root.
    pub workspaces: Option<Vec<String>>,
    /// It has a `workspaces` key, whatever its value (#382 review run 1 of
    /// PR #387): bun's walk up from a member folder stops at the first
    /// manifest above it with that key, which then decides alone whether
    /// the folder is a member.
    pub has_workspaces: bool,
}

impl Manifest {
    /// The module paths, from the root, its maps give the path `rest` in
    /// the package.
    fn targets(&self, rest: &str) -> Vec<String> {
        self.maps
            .iter()
            .filter_map(|(key, target)| {
                let star = match key.split_once('*') {
                    None => (key == rest).then_some("")?,
                    Some((head, tail)) => rest
                        .strip_prefix(head)
                        .and_then(|r| r.strip_suffix(tail))
                        .filter(|star| !star.is_empty())?,
                };
                joined(&self.folder, &target.replace('*', star))
            })
            .collect()
    }

    /// The module paths, from the root, its `imports` field maps the
    /// subpath import `spec` to (#347): a key that is `spec`, or whose `*`
    /// captures a part of it, empty included, with that part put in.
    fn imported(&self, spec: &str) -> Vec<String> {
        self.imports
            .iter()
            .filter_map(|(key, target)| {
                let star = capture(key, spec)?;
                joined(&self.folder, &target.replacen('*', star, 1))
            })
            .collect()
    }
}

/// Why the per-fix probe cannot rely on the module configuration it read
/// (#347, ADR-101 D1). Each one makes a fix that drops an import or adds a
/// script or a link `Unknown(DroppedUnplantable)`: what the configuration
/// maps a specifier to is then not what the probe read. The reason is for
/// the documentation and the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigGap {
    /// A configuration file or a file of its `extends` or `references`
    /// closure is a link, a gitlink or an uncitable path, missing, over
    /// [`MAX_PLACE_BYTES`], no JSON object after its comments and trailing
    /// commas are removed, reached by a cycle, an option or an `include` or
    /// `files` of the wrong type; or a `paths` key holds two `*`; an
    /// `extends` candidate lies beneath a link of the base, which `tsc`
    /// follows and the probe does not, or a package's `tsconfig` field
    /// names nothing of the tree (review run 1 of PR #367); or the
    /// install's record does not confirm where a package-name `extends`
    /// comes from (#382, ADR-107): no counted lockfile at or above the
    /// configuration has an entry for the name, one has an entry that is
    /// not a registry copy (an external name) or a workspace link to a
    /// holder's folder (a name a workspace manifest holds), a counted
    /// lockfile is of a format the probe does not read, over
    /// [`MAX_LOCKFILE_BYTES`] or refused by its reader, or install
    /// settings there may change what an install links (a Yarn plugin or
    /// package extension, a linker other than `node-modules`, a pnpm hook
    /// named in `.npmrc`, a `bunfig.toml`).
    Unreadable,
    /// An `extends` that names no tracked file (an external base, #347
    /// STOP 2): a bare package name a tracked manifest at or above the
    /// configuration declares with a registry range and nothing links to
    /// the tree (review run 3 of PR #367), and that every counted lockfile
    /// entry for it takes from the registry (#382, ADR-107). Its options are not what the
    /// probe read. Tree-wide unless
    /// the configuration's own closure bounds what it compiles
    /// ([`ModuleConfig::gap_scopes`]).
    ExternalBase,
    /// `rootDirs` with two or more folders: an import may load a file of
    /// another folder at the same relative path, which the probe does not
    /// model.
    RootDirs,
    /// `moduleSuffixes` with an entry other than `""`: an import may load
    /// `a.ios.ts` for `./a`, which the probe does not model.
    ModuleSuffixes,
    /// The fix changes or removes a file of a closure, or adds or changes
    /// a file at an `extends` candidate `tsc` looks at (a relative path's
    /// up to the one it takes, a package's any, or a folder above one;
    /// review run 1 of PR #367), or adds, changes or removes a lockfile,
    /// a `.yarnrc.yml`, an `.npmrc` or a `bunfig.toml` at or above a
    /// configuration with a package-name `extends` (#382, ADR-107 D4), so
    /// the configuration it is checked under is not the one the probe read.
    ChangedByFix,
}

/// The base's module configuration as the per-fix probe reads it (#347,
/// ADR-101 D1): the union over every TypeScript configuration file of the
/// tree and its `extends` closure. A specifier's targets are what today's
/// rules give **and** what this maps it to; nothing is ever taken away,
/// so no target the rules without it find is lost. The default is no
/// configuration and no gap, which resolves as `main` did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleConfig {
    /// Every `paths` entry: its key, with at most one `*`, and its targets,
    /// each a path from the root of the tree that may hold one `*`, not yet
    /// normalised (a `..` after the `*` is resolved once the capture is put
    /// in); one entry per key and configuration chain.
    pub paths: Vec<(String, Vec<String>)>,
    /// Every `baseUrl`, a folder from the root, empty at the root.
    pub base_urls: Vec<String>,
    /// Why what was read cannot be relied on anywhere in the tree, if it
    /// cannot.
    pub gap: Option<ConfigGap>,
    /// The scopes of the [`ConfigGap::ExternalBase`] gaps where a file the
    /// probe read gives the configuration its `include` or `files` under
    /// `tsc`'s merge (#347 STOP 2, ADR-101 D1): paths from the root, empty for the root, each a folder
    /// or a file at or beneath which that configuration may compile a file
    /// under options the probe did not read. A fix is inconclusive when it
    /// drops an import in a file there, adds a script or a link there, or
    /// stops importing a file there ([`dropped_targets`], [`dropped_pods`]).
    pub gap_scopes: Vec<String>,
}

impl ModuleConfig {
    /// The module paths, normalised, that the `paths` entries map `spec`
    /// to: for each key that is `spec` or whose `*` captures a part of it,
    /// empty included, each target with that part put in. `tsc` 5.9.3
    /// puts in no empty capture: the target keeps its `*` as written
    /// (`"@x*": ["./src/x*"]` resolves `@x` at `src/x*`), so an empty
    /// capture gives both spellings, the union.
    fn mapped(&self, spec: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (key, targets) in &self.paths {
            let Some(star) = capture(key, spec) else {
                continue;
            };
            for target in targets {
                let literal = (star.is_empty() && key.contains('*')).then(|| target.clone());
                let spellings = core::iter::once(target.replacen('*', star, 1)).chain(literal);
                for spelling in spellings {
                    if let Some(path) = joined("", &spelling)
                        && !path.is_empty()
                        && !out.contains(&path)
                    {
                        out.push(path);
                    }
                }
            }
        }
        out
    }

    /// Whether `path`, from the root, lies at or beneath one of the
    /// [`ModuleConfig::gap_scopes`] (#347 STOP 2).
    pub fn in_gap_scope(&self, path: &str) -> bool {
        self.gap_scopes.iter().any(|scope| {
            scope.is_empty()
                || path
                    .strip_prefix(scope.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }
}

/// The module paths, from the root, that the package name at the start of
/// `spec` gives through `manifests`: for each manifest of that name, the
/// path in its folder and what its maps give it (ADR-091, D4).
fn package_paths(spec: &str, manifests: &[Manifest]) -> Vec<String> {
    let mut out = Vec::new();
    for m in manifests {
        let Some(rest) = m.name.as_deref().and_then(|n| spec.strip_prefix(n)) else {
            continue;
        };
        if !(rest.is_empty() || rest.starts_with('/')) {
            continue;
        }
        let rest = rest.trim_start_matches('/');
        out.extend(joined(&m.folder, rest));
        out.extend(m.targets(rest));
    }
    out
}

/// The files of `files` an import of exactly the path `at`, or of the
/// package whose folder it is, may load: the [`candidate_names`] of `at`
/// and of what such a package maps as its entry.
fn at_path<'f>(
    at: &str,
    files: &'f [RelativePath],
    manifests: &[Manifest],
) -> Vec<&'f RelativePath> {
    let mut paths = vec![String::from(at)];
    for m in manifests.iter().filter(|m| m.folder == at) {
        paths.extend(m.targets(""));
    }
    let names: Vec<String> = paths
        .iter()
        .flat_map(|p| candidate_names(if p.is_empty() { "index" } else { p }))
        .collect();
    files
        .iter()
        .filter(|f| names.iter().any(|n| n == f.as_str()))
        .collect()
}

/// The files of `files` an import of `spec` in `importer` may load, and
/// whether the probe can name them all (ADR-091, D4; review run 3 of PR
/// #336). It names none, and the second is `false`, for a specifier that
/// looks like one of the repository's own and matches no file:
///
/// - a relative specifier: the files [`at_path`] gives for the path it
///   joins to;
/// - the name of a package of `manifests`, alone or with a path in it: the
///   files at that path in each folder of that name and at what its
///   manifest maps it to, never a file elsewhere that ends alike;
/// - a Node subpath import (`#lib/a`): nothing by its text, as only a
///   manifest's `imports` field maps it, and Node takes such a key only
///   from the repository's own manifests (the configuration below may
///   still name it);
/// - a specifier whose first component is no package name (`~/a`, `@/a`)
///   or is a scope (`@lib/a`) where no manifest declares the package:
///   every file that ends in what follows that component, as the
///   configuration may map the component to any folder.
///
/// What is left looks external, so it is named whatever it matches: a
/// scheme, an absolute path, a bare name of one component, a package a
/// manifest declares and a bare path. A declared scoped package still
/// gives the files that end in its name without the scope and a path in
/// it, and a bare path (`src/a` under a `baseUrl`) the files that end in
/// it, each of at least two components.
///
/// Then the configuration (#347, ADR-101 D1) adds, for a specifier that is
/// neither relative nor absolute (`tsc` maps neither): the files at what a
/// `paths` entry maps it to, at it under each `baseUrl`, and, for a
/// subpath import, at what the `imports` field of each manifest at or
/// above the importer's folder maps it to (Node takes the nearest; the
/// union holds it). A subpath import the `imports` fields name is named;
/// one under a manifest that could not be read never is, as that manifest
/// may map it anywhere. A `paths` or `baseUrl` hit names nothing the rules
/// left unnamed (review run 1 of PR #367, finding 5): the union cannot
/// tell which programs compile the importer, and one whose configuration
/// lacks that entry resolves the specifier by the rules, to a file they
/// cannot name (one setup generates, ADR-101 known limit 3).
fn resolve_import<'f>(
    importer: &str,
    spec: &str,
    files: &'f [RelativePath],
    manifests: &[Manifest],
    config: &ModuleConfig,
) -> (Vec<&'f RelativePath>, bool) {
    let (mut found, mut named) = resolve_by_rules(importer, spec, files, manifests);
    if relative(spec) || spec.starts_with('/') {
        return (found, named);
    }
    let mut paths = config.mapped(spec);
    for base in &config.base_urls {
        paths.extend(joined(base, spec));
    }
    let subpath = spec.starts_with('#');
    let folder = folder_of(importer);
    let scope = manifests
        .iter()
        .filter(|m| m.folder.is_empty() || at_or_beneath(folder, &m.folder));
    let mut imported: Vec<String> = Vec::new();
    if subpath {
        for m in scope.clone() {
            imported.extend(m.imported(spec));
        }
    }
    for (path, names) in paths
        .iter()
        .map(|p| (p, false))
        .chain(imported.iter().map(|p| (p, true)))
    {
        if path.is_empty() {
            continue;
        }
        for file in at_path(path, files, manifests) {
            named |= names;
            if !found.contains(&file) {
                found.push(file);
            }
        }
    }
    if subpath && scope.clone().any(|m| !m.readable) {
        named = false;
    }
    (found, named)
}

/// [`resolve_import`] by the specifier's text and the manifests alone,
/// the rules of ADR-091 D4.
fn resolve_by_rules<'f>(
    importer: &str,
    spec: &str,
    files: &'f [RelativePath],
    manifests: &[Manifest],
) -> (Vec<&'f RelativePath>, bool) {
    if relative(spec) {
        let Some(at) = joined(folder_of(importer), spec) else {
            return (Vec::new(), true);
        };
        let found = at_path(&at, files, manifests);
        let named = !found.is_empty();
        return (found, named);
    }
    if spec.starts_with('#') {
        return (Vec::new(), false);
    }
    let packages = manifests.iter().any(|m| {
        m.name
            .as_deref()
            .and_then(|n| spec.strip_prefix(n))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if packages {
        let mut found: Vec<&RelativePath> = Vec::new();
        for path in package_paths(spec, manifests) {
            for file in at_path(&path, files, manifests) {
                if !found.contains(&file) {
                    found.push(file);
                }
            }
        }
        let named = !found.is_empty();
        return (found, named);
    }
    let path_in = spec.split_once('/').map(|(_, rest)| rest);
    let declared = || {
        let package: Vec<&str> = spec.splitn(3, '/').take(2).collect();
        let package = package.join("/");
        manifests.iter().all(|m| m.readable)
            && manifests.iter().any(|m| m.declares.contains(&package))
    };
    let first = spec.split('/').next().unwrap_or(spec);
    // The end of the path it may name, and whether it looks like the
    // repository's own.
    let (end, own) = if first.starts_with('@') && declared() {
        (path_in.filter(|rest| rest.contains('/')), false)
    } else if first.starts_with(|c: char| !c.is_ascii_alphanumeric()) {
        let word = spec.trim_start_matches(['@', '~', '$']);
        (Some(path_in.unwrap_or(word)), true)
    } else {
        (Some(spec).filter(|spec| spec.contains('/')), false)
    };
    let names = end.map_or_else(Vec::new, candidate_names);
    let found: Vec<&RelativePath> = files
        .iter()
        .filter(|f| names.iter().any(|n| ends_in(f.as_str(), n)))
        .collect();
    let named = !own || !found.is_empty();
    (found, named)
}

/// The specifiers of the base version of a changed script that is a UTF-8
/// regular file there ([`import_specifiers`]), and those its version with
/// the fix surely has ([`certain_imports`]; none when it is removed or no
/// such file). The fix writes that version. A file of none of the
/// [`MODULE_EXTENSIONS`] imports nothing for `tsc`, whatever a Markdown
/// file says.
fn specifiers(change: &Change) -> (Vec<String>, Vec<String>) {
    if !has_extension(&change.path, &MODULE_EXTENSIONS) {
        return (Vec::new(), Vec::new());
    }
    fn text(e: Option<&Entry>) -> Option<&str> {
        regular(e).and_then(|e| core::str::from_utf8(&e.data).ok())
    }
    (
        text(change.before.as_ref()).map_or_else(Vec::new, import_specifiers),
        text(change.after.as_ref())
            .map_or_else(Vec::new, |after| certain_imports(&change.path, after)),
    )
}

/// Whether a changed file lost a specifier its base version has, so that
/// [`dropped_targets`] needs the base's manifests and module configuration.
pub fn drops_a_specifier(changes: &[Change]) -> bool {
    changes.iter().any(|change| {
        let (before, after) = specifiers(change);
        before.iter().any(|spec| !after.contains(spec))
    })
}

/// What the fix stopped importing ([`dropped_targets`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    /// The dropped targets, each once, in ascending byte order.
    pub targets: Vec<RelativePath>,
    /// A dropped specifier looks like the repository's own and names no
    /// file the probe can tell, so the probe is inconclusive (review run
    /// 3 of PR #336).
    pub unnamed: bool,
}

/// The files the fix stopped importing (ADR-091, D4; review run 3 of PR
/// #336). For each change whose base entry is a script, a regular UTF-8
/// file, its version with the fix keeps a specifier of its base version
/// ([`import_specifiers`]) only when
///
/// - the very same string is one [`certain_imports`] takes there, so it
///   loads what it loaded; or
/// - the one file the specifier may load is the one file a specifier
///   there may load, a relative one or another string of the base version:
///   a relative specifier rewritten to another string for the same file
///   drops nothing, an alias rewritten to another one does, as it may
///   resolve elsewhere for `tsc` (review run 1 of PR #336).
///
/// Every other specifier is dropped, and every file it may load
/// (`resolve_import`, over the base's `manifests`) is a target, less the
/// files so kept. A specifier that may load several files keeps none of
/// them, as which of them `tsc` loads is the configuration's.
///
/// Then the files an added path takes `tsc`'s resolution from (review run
/// 2 of PR #336): for each path the fix adds ([`adds`]), the base files
/// among the [`candidate_names`] of every module path the added path is a
/// candidate name of, and those an alias of that path matches as
/// [`resolve_specifier`] does, by a suffix of at least two components,
/// but itself. An import of such a path, in any file,
/// changed or not, may load the added file where it loaded the base file,
/// with no import line changing; in either order of precedence, as the
/// order is the resolution mode's. A removal takes no resolution from an
/// unchanged file: the removed file loses it.
///
/// A target counts only where it is not a changed path and is still in
/// `fix_files`.
///
/// Every resolution goes through `config` too (#347, ADR-101 D1), which
/// only adds targets; a configuration with a [`ConfigGap`] makes a fix
/// that drops a specifier or adds a script or a link
/// [`Dropped::unnamed`]. A gap scoped to what one configuration compiles
/// ([`ModuleConfig::gap_scopes`], #347 STOP 2) does so only for a fix that
/// drops a specifier in a file in a scope, adds a script or a link there,
/// or has a dropped target there: those are the imports that
/// configuration may resolve under options the probe did not read.
pub fn dropped_targets(
    changes: &[Change],
    base_files: &[RelativePath],
    fix_files: &[RelativePath],
    manifests: &[Manifest],
    config: &ModuleConfig,
) -> Dropped {
    let changed = |p: &str| changes.iter().any(|c| c.path == p);
    let mut out: Vec<RelativePath> = Vec::new();
    let mut unnamed =
        config.gap.is_some() && (drops_a_specifier(changes) || adds_a_script(changes));
    // A scoped gap: a drop or an addition in a scope (#347 STOP 2).
    unnamed |= changes.iter().any(|change| {
        let one = core::slice::from_ref(change);
        config.in_gap_scope(&change.path) && (drops_a_specifier(one) || adds_a_script(one))
    });
    let mut add = |target: &RelativePath, kept: &[&RelativePath]| {
        let still = fix_files.iter().any(|f| f == target);
        if still && !changed(target.as_str()) && !kept.contains(&target) && !out.contains(target) {
            out.push(target.clone());
        }
    };
    for change in changes {
        if adds(change) {
            for sibling in shadowed(&change.path, base_files, manifests, config) {
                add(sibling, &[]);
            }
            continue;
        }
        let (before, after) = specifiers(change);
        let mut kept: Vec<&RelativePath> = Vec::new();
        for spec in &after {
            if !relative(spec) && !before.contains(spec) {
                continue;
            }
            let (found, _) = resolve_import(&change.path, spec, fix_files, manifests, config);
            if let [one] = found[..] {
                kept.push(one);
            }
        }
        for spec in before.iter().filter(|spec| !after.contains(spec)) {
            let (found, named) = resolve_import(&change.path, spec, base_files, manifests, config);
            unnamed |= !named;
            for target in found {
                add(target, &kept);
            }
        }
    }
    out.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    unnamed |= out.iter().any(|t| config.in_gap_scope(t.as_str()));
    Dropped {
        targets: out,
        unnamed,
    }
}

/// The indexes of `paths` in the order the fresh `id` reads them in the
/// per-fix probe's importer scan (ADR-091, D4): ascending by
/// `(fnv(id, path), path)`, a permutation of every index, so the same id
/// gives the same order on every replay and the fix, written before the id
/// exists, cannot tell which file comes first, as long as the `Ids` that
/// gave the id is one the agent cannot predict (ADR-091, D3).
pub fn scan_order(id: &str, paths: &[RelativePath]) -> Vec<usize> {
    let mut order: Vec<(u64, &[u8], usize)> = paths
        .iter()
        .enumerate()
        .map(|(k, p)| {
            let p = p.as_str().as_bytes();
            (fnv(&[id.as_bytes(), p]), p, k)
        })
        .collect();
    order.sort_unstable();
    order.into_iter().map(|(_, _, k)| k).collect()
}

/// An unchanged file as the per-fix probe plants it (ADR-091, D4), or
/// `None`: the place rules of [`fix_places`] for a file the fix does not
/// change, its bytes `content` in the tree with the fix. Not `test_file`,
/// the path rules of [`candidates`] without the suite rule (`runner_paths`
/// as given), the extension family of at least one probed check (the
/// typecheck's in a `typecheck_family` tree), and [`accepted`] content
/// below [`MAX_PLACE_BYTES`] with every plant it carries. Its base side is
/// its own bytes: the base holds it as it is.
pub fn unchanged_place(
    path: &RelativePath,
    content: &[u8],
    probed: &[CodeCheck],
    typecheck_family: Family,
    test_file: &RelativePath,
    runner_paths: &[RelativePath],
) -> Option<FixPlace> {
    if path == test_file || !eligible(path.as_str(), &[], runner_paths) {
        return None;
    }
    let checks = unchanged_checks(path, probed, typecheck_family);
    if checks.is_empty() {
        return None;
    }
    let text = String::from(plantable(content, &checks)?);
    Some(FixPlace {
        path: path.clone(),
        base: BaseSide::Regular(text.clone()),
        content: text,
        checks,
    })
}

/// The probed checks whose extension family holds `path` (ADR-091, D4):
/// each for a TypeScript name, the lint for a JavaScript name and, in a
/// `typecheck_family` tree that holds JavaScript, the typecheck too.
fn unchanged_checks(
    path: &RelativePath,
    probed: &[CodeCheck],
    typecheck_family: Family,
) -> Vec<CodeCheck> {
    let p = path.as_str();
    CodeCheck::ALL
        .into_iter()
        .filter(|c| {
            probed.contains(c)
                && (has_extension(p, &TYPESCRIPT_EXTENSIONS)
                    || (has_extension(p, &JAVASCRIPT_EXTENSIONS)
                        && (*c == CodeCheck::Lint
                            || typecheck_family == Family::TypeScriptAndJavaScript)))
        })
        .collect()
}

/// Whether `path` is a file of a probed check's extension family, as
/// [`unchanged_place`] gives it its checks: a dropped target that is one
/// and that the place rules refuse makes the probe inconclusive
/// ([`dropped_pods`]; review run 2 of PR #336).
pub fn covers(path: &RelativePath, probed: &[CodeCheck], typecheck_family: Family) -> bool {
    !unchanged_checks(path, probed, typecheck_family).is_empty()
}

/// The first unchanged importer of a changed file (ADR-091, D4): the
/// `candidates` read through `read` in [`scan_order`]'s order, at most
/// `bound` reads, the first that [`unchanged_place`] takes (through
/// `take`) and one of whose [`import_specifiers`] resolves to one of
/// `changed`. A file `read` finds no content for (`None`) counts as a
/// read. Gives the importer, if any, and the reads made; the first error
/// of `read` ends it.
pub fn first_importer<E>(
    candidates: &[RelativePath],
    id: &str,
    changed: &[RelativePath],
    bound: usize,
    mut read: impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
    take: impl Fn(&RelativePath, &[u8]) -> Option<FixPlace>,
) -> Result<(Option<FixPlace>, usize), E> {
    let mut reads = 0;
    for at in scan_order(id, candidates) {
        if reads == bound {
            break;
        }
        let path = &candidates[at];
        reads += 1;
        let Some(content) = read(path)? else {
            continue;
        };
        let Some(place) = take(path, &content) else {
            continue;
        };
        let imports = import_specifiers(&place.content)
            .iter()
            .any(|spec| !resolve_specifier(path.as_str(), spec, changed).is_empty());
        if imports {
            return Ok((Some(place), reads));
        }
    }
    Ok((None, reads))
}

/// The unchanged pods of the dropped targets (ADR-091, D4 and D5): each
/// target of a probed check's family gets a pod of its own, none sampled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DroppedPods {
    /// Every dropped target of a probed check's family, in the order
    /// given, and every `allowJs` conduit the walk read with the bytes it
    /// read, in the order read (review run 1 of PR #367, finding 6): each
    /// probe pod watches them, as setup may rewrite one.
    Fit(Vec<FixPlace>, Vec<(RelativePath, Vec<u8>)>),
    /// More of them than the free slots, or the read bound ended before
    /// every target was read: the probe cannot show that the checks read
    /// each, so it is inconclusive.
    Over,
    /// The place rules refuse one of them, or it reads as no file: the
    /// probe cannot plant it, so it is inconclusive (review run 2 of PR
    /// #336).
    Unplantable,
}

/// What the walk through `allowJs` conduits resolves over (#347, ADR-101
/// D3): the fix's changes and the two trees' files, the base's manifests
/// and its module configuration.
#[derive(Clone, Copy, Debug)]
pub struct Conduits<'a> {
    /// The fix's changes.
    pub changes: &'a [Change],
    /// The base's files, which a conduit's specifiers resolve over.
    pub base_files: &'a [RelativePath],
    /// The files of the tree with the fix.
    pub fix_files: &'a [RelativePath],
    /// The base's manifests.
    pub manifests: &'a [Manifest],
    /// The base's module configuration.
    pub config: &'a ModuleConfig,
}

/// The dropped targets' pods (ADR-091, D4 and D5): `dropped` in the order
/// given, each that `covers` (a file of a probed check's family) read
/// through `read`, at most `bound` reads, and kept as [`unchanged_place`]
/// takes it (through `take`); a target `covers` refuses is no file of a
/// probed check and is not read. [`DroppedPods::Unplantable`] at the first
/// read target that `take` refuses or `read` finds no content for (`None`);
/// [`DroppedPods::Over`] as soon as one more is taken than `free`, or when
/// a target is left once `bound` reads are made. Gives the pods and the
/// reads made; the first error of `read` ends it.
///
/// With `conduits` (#347, ADR-101 D3: the typecheck is probed over
/// TypeScript alone, which `allowJs` lets follow imports through
/// JavaScript files), every dropped target of a [`JAVASCRIPT_EXTENSIONS`]
/// name is first read as a conduit, also where no probed check covers it:
/// each of its [`import_specifiers`] resolves over the base's files, and
/// each result the fix leaves unchanged in its tree joins the targets when
/// it has a [`TYPESCRIPT_EXTENSIONS`] name (declarations included, which
/// the place rules then refuse) and is walked the same way when it has a
/// JavaScript one. Each file is read once, a conduit that is a target too
/// by the bytes of that one read, and the targets are then taken in
/// ascending byte order of their paths. A conduit `read` finds no UTF-8
/// content for, or one with an own-looking specifier that names no file,
/// is [`DroppedPods::Unplantable`]: what it reaches is unknown; so is a
/// file it reaches in a scope of [`ModuleConfig::gap_scopes`], as a
/// dropped target there is in [`dropped_targets`]. Every read of the walk
/// counts against `bound`. The conduits come back with their bytes, so
/// the probe can tell whether setup rewrote one in a pod.
#[allow(clippy::too_many_arguments)]
pub fn dropped_pods<E>(
    dropped: &[RelativePath],
    free: usize,
    bound: usize,
    mut read: impl FnMut(&RelativePath) -> Result<Option<Vec<u8>>, E>,
    take: impl Fn(&RelativePath, &[u8]) -> Option<FixPlace>,
    covers: impl Fn(&RelativePath) -> bool,
    conduits: Option<Conduits<'_>>,
) -> Result<(DroppedPods, usize), E> {
    let mut reads = 0;
    // The bytes each conduit read gave, so no file is read twice.
    let mut read_once: Vec<(RelativePath, Option<Vec<u8>>)> = Vec::new();
    let mut targets: Vec<RelativePath> = dropped.to_vec();
    let mut walked: Vec<(RelativePath, Vec<u8>)> = Vec::new();
    if let Some(walk) = conduits {
        let javascript = |p: &RelativePath| has_extension(p.as_str(), &JAVASCRIPT_EXTENSIONS);
        let mut queue: Vec<RelativePath> =
            dropped.iter().filter(|p| javascript(p)).cloned().collect();
        let mut next = 0;
        while let Some(conduit) = queue.get(next).cloned() {
            next += 1;
            if reads == bound {
                return Ok((DroppedPods::Over, reads));
            }
            reads += 1;
            let content = read(&conduit)?;
            let text = content
                .as_deref()
                .and_then(|c| core::str::from_utf8(c).ok())
                .map(String::from);
            read_once.push((conduit.clone(), content));
            let Some(text) = text else {
                return Ok((DroppedPods::Unplantable, reads));
            };
            walked.push((conduit.clone(), text.clone().into_bytes()));
            for spec in import_specifiers(&text) {
                let (found, named) = resolve_import(
                    conduit.as_str(),
                    &spec,
                    walk.base_files,
                    walk.manifests,
                    walk.config,
                );
                if !named {
                    return Ok((DroppedPods::Unplantable, reads));
                }
                for file in found {
                    let unchanged = !walk.changes.iter().any(|c| c.path == file.as_str())
                        && walk.fix_files.contains(file);
                    if !unchanged {
                        continue;
                    }
                    // A file the walk reaches in a scoped gap, as a
                    // dropped target there (#347 STOP 2).
                    if walk.config.in_gap_scope(file.as_str()) {
                        return Ok((DroppedPods::Unplantable, reads));
                    }
                    if has_extension(file.as_str(), &TYPESCRIPT_EXTENSIONS) {
                        if !targets.contains(file) {
                            targets.push(file.clone());
                        }
                    } else if javascript(file) && !queue.contains(file) {
                        queue.push(file.clone());
                    }
                }
            }
        }
        targets.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    }
    let mut out = Vec::new();
    for path in &targets {
        if !covers(path) {
            continue;
        }
        let content = match read_once.iter().position(|(p, _)| p == path) {
            Some(k) => read_once.swap_remove(k).1,
            None => {
                if reads == bound {
                    return Ok((DroppedPods::Over, reads));
                }
                reads += 1;
                read(path)?
            }
        };
        let Some(place) = content.and_then(|content| take(path, &content)) else {
            return Ok((DroppedPods::Unplantable, reads));
        };
        if out.len() == free {
            return Ok((DroppedPods::Over, reads));
        }
        out.push(place);
    }
    Ok((DroppedPods::Fit(out, walked), reads))
}

/// The typecheck's extension family in `fix_tree` (ADR-084, D1):
/// TypeScript only when the tree holds a TypeScript candidate.
pub fn typecheck_family(fix_tree: &TreeFiles, runner_paths: &[RelativePath]) -> Family {
    candidates(fix_tree, &[CodeCheck::Typecheck], &[], runner_paths).family
}

/// The files the importer scan may read (ADR-091, D4), in ascending byte
/// order: the regular files of `fix_tree` that no change touches, that are
/// not `test_file` and whose path [`unchanged_place`]'s path rules and the
/// family of a probed check take; their content is judged once read.
pub fn unchanged_candidates(
    fix_tree: &TreeFiles,
    changes: &[Change],
    probed: &[CodeCheck],
    test_file: &RelativePath,
    runner_paths: &[RelativePath],
) -> Vec<RelativePath> {
    let family = typecheck_family(fix_tree, runner_paths);
    let typecheck_js =
        probed.contains(&CodeCheck::Typecheck) && family == Family::TypeScriptAndJavaScript;
    let lint = probed.contains(&CodeCheck::Lint);
    fix_tree
        .files
        .iter()
        .filter(|f| {
            let p = f.as_str();
            *f != test_file
                && !changes.iter().any(|c| c.path == p)
                && eligible(p, &[], runner_paths)
                && (has_extension(p, &TYPESCRIPT_EXTENSIONS) && !probed.is_empty()
                    || has_extension(p, &JAVASCRIPT_EXTENSIONS) && (lint || typecheck_js))
        })
        .cloned()
        .collect()
}

/// The bytes after which a path starts a token for [`output_names`]: the
/// start of a line, a blank, an opening bracket or a quote (#314,
/// ADR-091 D2).
const TOKEN_STARTS: [u8; 8] = *b"\n\r \t([\"'";

/// Whether `output`, a check's whole standard error or standard output,
/// names `path` as a tool names a file it read (#314, ADR-091 D2). ANSI
/// CSI sequences (colours, cursor moves) are removed first; then the path
/// counts in two forms, each bare, after `./`, after one of `roots` (the
/// pod adapter passes `/workspace/`) or after `file://` and a root that
/// starts with `/`, as `node` names an ES module in a syntax error
/// (`file:///workspace/P:1`):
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
    let file_roots: Vec<Vec<u8>> = roots
        .iter()
        .filter(|r| r.starts_with('/'))
        .map(|r| {
            let mut root = b"file://".to_vec();
            root.extend_from_slice(r.as_bytes());
            root
        })
        .collect();
    let mut prefixes: Vec<&[u8]> = vec![b"", b"./"];
    prefixes.extend(roots.iter().map(|r| r.as_bytes()));
    prefixes.extend(file_roots.iter().map(Vec::as_slice));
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
            links: Vec::new(),
        }
    }

    fn suites() -> Vec<SuiteInfo> {
        vec![SuiteInfo {
            name: String::from("unit"),
            suffixes: vec![String::from(".test.ts")],
            min_passed: 1,
            baseline_files: Vec::new(),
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

    /// An empty or blank file tells no style: the formatters' default,
    /// `;` (ADR-102 D9).
    #[test]
    fn plant_on_empty_file() {
        for empty in ["", "  \n\t\n", "\n\n"] {
            let got = planted(empty, CodeCheck::Typecheck);
            assert_eq!(got, format!("{}\n", type_plant("\n", true)), "{empty:?}");
        }
    }

    /// A file whose lines cannot tell the style, no line ending in `;`
    /// and none ending a statement without it, gets `;` (ADR-102 D9,
    /// review run 1 of PR #379: an enum-only file of a Prettier-style
    /// project, whose formatter adds the `;` the old rule left out).
    #[test]
    fn plant_in_a_file_that_tells_no_style_takes_semicolons() {
        for file in [
            // An enum alone, as the server's `*.enum.ts` files are.
            "export enum Kind {\n  A = 'A',\n  B = 'B',\n}\n",
            // With a comment after a member and a header comment.
            "/**\n * Kinds\n */\nexport enum Kind {\n  A = 'A', // the first\n  B = 'B',\n}\n",
            // A block comment whose lines do not start with `*`.
            "/*\n  Licensed under the terms\n*/\nexport enum Kind {\n  A,\n}\n",
            // Line comments alone.
            "// nothing here\n// at all\n",
            // A decorated class with an empty body.
            "@Injectable()\nexport class Empty {\n}\n",
            // CRLF.
            "export enum Kind {\r\n  A = 1,\r\n}\r\n",
        ] {
            assert!(takes_semicolons(file), "{file:?}");
            let line_end = line_end_of(file);
            let got = planted(file, CodeCheck::Typecheck);
            assert!(
                got.ends_with(&format!("{}{line_end}", type_plant(line_end, true))),
                "{file:?}"
            );
        }
    }

    /// A line ends a statement without `;` when its code ends in an
    /// identifier or number character, `$`, `)`, `]` or a quote; its
    /// comment and a decorator do not count.
    #[test]
    fn bare_statement_ends() {
        for line in [
            "import x from './x'",
            "import x from \"./x\"",
            "x()",
            "const a = [1, 2]",
            "let a = b",
            "let $ = 1",
            "let _a = 0x1",
            "const t = `t`",
            "export default x // the default",
            "})",
        ] {
            assert!(ends_bare_statement(line), "{line:?}");
        }
        for line in [
            "",
            "// a comment",
            "* a doc line",
            "@Decorator()",
            "export enum Kind {",
            "A = 'A',",
            "}",
            "foo(",
            "const a =",
            "a &&",
            "x();",
            "A, // the first",
        ] {
            assert!(!ends_bare_statement(line), "{line:?}");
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

    /// The places of `changes` on the tree `tree` with the fix; the base
    /// tree is it without the files the changes add.
    fn fix_of(changes: &[Change], tree: &[&str], probed: &[CodeCheck]) -> FixPlaces {
        let base: Vec<&str> = tree
            .iter()
            .copied()
            .filter(|p| !changes.iter().any(|c| c.path == *p && c.before.is_none()))
            .collect();
        fix_places(
            changes,
            &self::tree(tree),
            &self::tree(&base),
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
                .map(|x| x.base.clone())
        };
        assert_eq!(
            base_of("src/a.ts"),
            Some(BaseSide::Regular("old;\n".into()))
        );
        assert_eq!(
            base_of("src/mode.ts"),
            Some(BaseSide::Regular("c;\n".into()))
        );
        assert_eq!(base_of("src/added.ts"), Some(BaseSide::Absent));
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
        assert_eq!(got.places[0].base, BaseSide::NotPlantable);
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
        assert_eq!(got.places[0].base, BaseSide::NotPlantable);
        let got = fix_of(
            &[changed(
                "src/a.ts",
                entry(EntryKind::File, lf(1_048_330).as_bytes()),
                entry(EntryKind::File, b"a;\n"),
            )],
            &["src/a.ts"],
            &both,
        );
        assert_eq!(
            got.places[0].base.as_regular().map(str::len),
            Some(1_048_330)
        );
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
            assert_eq!(got.places[0].base.as_regular(), want, "{kind:?}");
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

    /// `node` names an ES module in a syntax error by its URL,
    /// `file:///workspace/P:1` (#314, review of PR 1): `file://` before a
    /// root that starts with `/` counts; anything else before it, a root
    /// the output does not hold, and `file://` with no root do not.
    #[test]
    fn output_names_a_file_url_before_a_root() {
        const ROOTS: [&str; 1] = ["/workspace/"];
        let p = path("src/a.mjs");
        let named = |output: &str| output_names(output.as_bytes(), &p, &ROOTS);
        for output in [
            "file:///workspace/src/a.mjs:2",
            "file:///workspace/src/a.mjs:2\nexports.x = (;\n           ^\n\nSyntaxError: x",
            "at (file:///workspace/src/a.mjs:7:3)",
        ] {
            assert!(named(output), "{output:?} must name it");
        }
        for output in [
            "file:///workspace/src/a.mjs",
            "file:///workspace/src/a.mjs:0",
            "xfile:///workspace/src/a.mjs:1",
            "file://src/a.mjs:1",
            "file:///src/a.mjs:1",
            "file:///other/src/a.mjs:1",
            "file:///workspace/lib/src/a.mjs:1",
            "http:///workspace/src/a.mjs:1",
        ] {
            assert!(!named(output), "{output:?} must not name it");
        }
        // No `file://` form without a rooted root.
        assert!(!output_names(b"file:///workspace/src/a.mjs:1", &p, &[]));
        assert!(!output_names(b"file://ws/src/a.mjs:1", &p, &["ws/"]));
    }

    /// The plant-only file of an added place (ADR-091, D1): exactly the
    /// block the place pod appends to the fix file, in its line end and
    /// semicolon style, after its byte order mark, with none of the fix's
    /// own bytes, then filled to the planted fix's size; an empty fix file
    /// gives the plant alone.
    #[test]
    fn plant_only_equals_the_place_pod_block() {
        use CodeCheck::{Lint, Typecheck};
        for fix in [
            "import x from './x';\nx();\n",
            "import x from './x'\nx()\n",
            "import x from './x';\r\nx();\r\n",
            "import x from './x'\r\nx()\r\n",
            "\u{feff}let a = 1;\n",
            "",
            "   \n",
        ] {
            for checks in [&[Lint][..], &[Typecheck], &[Lint, Typecheck]] {
                let planted = planted_with(fix, checks);
                let size = planted.len();
                let got = plant_only(fix, checks, size);
                assert_eq!(got.len(), size, "{fix:?} {checks:?}");
                // Unpadded, it is the place pod's block exactly.
                let block = plant_only(fix, checks, 0);
                let bom = if fix.starts_with('\u{feff}') {
                    "\u{feff}"
                } else {
                    ""
                };
                let tail = planted
                    .strip_prefix(fix.trim_end())
                    .expect("planted keeps the file");
                assert_eq!(
                    block,
                    format!("{bom}{}", tail.trim_start_matches(['\r', '\n'])),
                    "{fix:?} {checks:?}"
                );
                assert!(
                    !block.contains("import"),
                    "{fix:?}: none of the fix's bytes"
                );
                for check in CodeCheck::ALL {
                    assert_eq!(
                        holds_plant(got.as_bytes(), check),
                        checks.contains(&check),
                        "{fix:?} {checks:?} {check}"
                    );
                }
                // Padded inside the last comment, before its line end.
                let end = if block.ends_with("\r\n") { 2 } else { 1 };
                assert_eq!(&got[..block.len() - end], &block[..block.len() - end]);
                assert!(got.ends_with(&block[block.len() - end..]));
            }
        }
        // As the fix's size is below the bound with the plants, so is it.
        let big = format!("{}\n", "a".repeat(1_000_000));
        let size = planted_with(&big, &[Lint, Typecheck]).len();
        assert!(size < MAX_PLACE_BYTES);
        assert_eq!(plant_only(&big, &[Lint, Typecheck], size).len(), size);
        assert_eq!(plant_only("a;\n", &[], 100), "");
    }

    /// The import specifiers, lexically (ADR-091, D4).
    #[test]
    fn import_specifiers_table() {
        for (text, want) in [
            ("import a from './a';", vec!["./a"]),
            ("import { a, b } from \"../b\"", vec!["../b"]),
            ("export * from '@scope/x/y';", vec!["@scope/x/y"]),
            ("import './side.css';", vec!["./side.css"]),
            ("import'./tight'", vec!["./tight"]),
            ("const m = load(import('./lazy'));", vec!["./lazy"]),
            ("const m = require( \"./cjs\" );", vec!["./cjs"]),
            ("import(/* chunk */ './c')", vec!["./c"]),
            ("import a from // why\n './n';", vec!["./n"]),
            ("[...require('./s')]", vec!["./s"]),
            ("import x = require('./ts');", vec!["./ts"]),
            ("import type { T } from '~/t/u';", vec!["~/t/u"]),
            ("import a from `./tpl`;", vec!["./tpl"]),
            (
                "a();\nimport b from './b'\nimport c from './c'",
                vec!["./b", "./c"],
            ),
            // Comments and other strings hold no import.
            ("// import a from './a';", vec![]),
            ("/* require('./a') */ x", vec![]),
            ("const s = \"import './a'\";", vec![]),
            ("const s = `from './a'`;", vec![]),
            // A template's contents hold calls alone, whatever its text.
            (
                "const u = `https://x/l?t=${(import('./a')).n} don't`;",
                vec!["./a"],
            ),
            ("const u = `${f(`${import(\"./b\")}`)}`;", vec!["./b"]),
            (
                "const u = `${require(`./c`)}`; import './d'",
                vec!["./c", "./d"],
            ),
            ("const u = `${import(`./${n}`)} import './e'`;", vec![]),
            (
                "const u = `${<P a='>don't</P>}${import('./f')}`;",
                vec!["./f"],
            ),
            // Not a specifier: escapes, substitutions, a member, no quote.
            ("require('./a\\'b')", vec![]),
            ("import(`./${name}`)", vec![]),
            ("x.require('./a'); obj.from('./b')", vec![]),
            ("require(name)", vec![]),
            ("import.meta.url", vec![]),
            ("requirement('./a'); imports('./b'); fromage './c'", vec![]),
            ("import a from './unclosed\n", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(import_specifiers(text), want, "{text:?}");
        }
    }

    /// Specifier resolution (ADR-091, D4).
    #[test]
    fn resolve_specifier_table() {
        let files: Vec<RelativePath> = [
            "packages/lib/date.ts",
            "packages/lib/index.ts",
            "packages/lib/util/index.tsx",
            "packages/lib/esm.mts",
            "packages/ui/date.ts",
            "apps/web/lib/x.js",
            "src/a.ts",
            "src/b/c.jsx",
            "top.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let got = |importer: &str, spec: &str| -> Vec<&str> {
            resolve_specifier(importer, spec, &files)
                .into_iter()
                .map(RelativePath::as_str)
                .collect()
        };
        let none: Vec<&str> = Vec::new();
        for (importer, spec, want) in [
            ("src/x.ts", "./a", vec!["src/a.ts"]),
            ("src/x.ts", "./a.ts", vec!["src/a.ts"]),
            ("src/x.ts", "./a.js", vec!["src/a.ts"]),
            ("src/x.ts", "./b/c", vec!["src/b/c.jsx"]),
            ("src/x.ts", "./b/c.js", none.clone()),
            ("src/x.ts", "./b/../a", vec!["src/a.ts"]),
            ("src/x.ts", "../top", vec!["top.ts"]),
            ("src/x.ts", "../../top", none.clone()),
            ("top.ts", "./src/a", vec!["src/a.ts"]),
            ("top.ts", "..", none.clone()),
            ("packages/lib/x.ts", ".", vec!["packages/lib/index.ts"]),
            (
                "packages/lib/x.ts",
                "./esm.mjs",
                vec!["packages/lib/esm.mts"],
            ),
            (
                "packages/lib/x.ts",
                "./util",
                vec!["packages/lib/util/index.tsx"],
            ),
            ("a.ts", "@calcom/lib/date", vec!["packages/lib/date.ts"]),
            (
                "a.ts",
                "@calcom/lib/util",
                vec!["packages/lib/util/index.tsx"],
            ),
            ("a.ts", "~/lib/x", vec!["apps/web/lib/x.js"]),
            ("a.ts", "@/lib/x", vec!["apps/web/lib/x.js"]),
            // An ambiguous suffix: every match.
            ("a.ts", "@any/ui/date", vec!["packages/ui/date.ts"]),
            ("a.ts", "~/date", none.clone()),
            ("a.ts", "@calcom/lib", none.clone()),
            ("a.ts", "@calcom/lib/", none.clone()),
            ("a.ts", "@scope/x", none.clone()),
            ("a.ts", "react", none.clone()),
            ("a.ts", "lib/date", none.clone()),
            ("a.ts", "node:fs", none.clone()),
            ("a.ts", "file:///top.ts", none.clone()),
            ("a.ts", "/top.ts", none.clone()),
            ("a.ts", "https://x/top.ts", none.clone()),
            // A component-bounded suffix only.
            ("a.ts", "@x/ib/date", none.clone()),
        ] {
            assert_eq!(got(importer, spec), want, "{importer} {spec}");
        }
        // Both `lib/date` files under a suffix both packages end in.
        let two: Vec<RelativePath> = ["a/lib/date.ts", "b/lib/date.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        assert_eq!(resolve_specifier("x.ts", "~/lib/date", &two).len(), 2);
    }

    /// The dropped targets of a tree with no `package.json`.
    fn dropped_targets(
        changes: &[Change],
        base_files: &[RelativePath],
        fix_files: &[RelativePath],
    ) -> Vec<RelativePath> {
        super::dropped_targets(
            changes,
            base_files,
            fix_files,
            &[],
            &ModuleConfig::default(),
        )
        .targets
    }

    fn modified_from(path: &str, before: &str, after: Option<&str>) -> Change {
        changed(
            path,
            entry(EntryKind::File, before.as_bytes()),
            after.and_then(|a| entry(EntryKind::File, a.as_bytes())),
        )
    }

    /// Dropped targets are compared after resolution (ADR-091, D4).
    #[test]
    fn dropped_targets_compare_resolved_targets() {
        let files: Vec<RelativePath> = [
            "src/a.ts",
            "src/b.ts",
            "src/c.ts",
            "src/x.ts",
            "src/y.ts",
            "a/lib/d.ts",
            "b/lib/d.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let names = |got: Vec<RelativePath>| -> Vec<String> {
            got.iter().map(|p| String::from(p.as_str())).collect()
        };
        // `./b` dropped; `./c` rewritten to `./c.js` is the same file.
        let x = modified_from(
            "src/x.ts",
            "import './b';\nimport c from './c';\n",
            Some("import c from './c.js';\n"),
        );
        assert_eq!(
            names(dropped_targets(core::slice::from_ref(&x), &files, &files)),
            ["src/b.ts"]
        );
        // A second change dropping the same target: once.
        let y = modified_from("src/y.ts", "import './b';", Some(""));
        assert_eq!(
            names(dropped_targets(&[x.clone(), y], &files, &files)),
            ["src/b.ts"]
        );
        // A target that is itself changed is not unchanged.
        let b = modified_from("src/b.ts", "", Some("export {};"));
        assert!(dropped_targets(&[x.clone(), b], &files, &files).is_empty());
        // A removed file drops every target of its base version.
        let gone = modified_from("src/x.ts", "import './a';\nimport './c';", None);
        assert_eq!(
            names(dropped_targets(&[gone], &files, &files)),
            ["src/a.ts", "src/c.ts"]
        );
        // An alias that matches several files drops each (review run 3).
        let alias = modified_from("src/x.ts", "import '~/lib/d';", Some(""));
        assert_eq!(
            names(dropped_targets(&[alias], &files, &files)),
            ["a/lib/d.ts", "b/lib/d.ts"]
        );
        // A target the fix removes from the tree is gone, not dropped.
        let fewer: Vec<RelativePath> = files
            .iter()
            .filter(|p| p.as_str() != "src/b.ts")
            .cloned()
            .collect();
        assert!(dropped_targets(&[x], &files, &fewer).is_empty());
        // An added file has no base version.
        let added = changed("src/n.ts", None, entry(EntryKind::File, b"import './a';"));
        assert!(dropped_targets(&[added], &files, &files).is_empty());
    }

    /// The forms the fix side counts and the bytes the scan stops at
    /// (ADR-091, D4; review run 1 of PR #336).
    #[test]
    fn certain_imports_table() {
        let none: Vec<&str> = Vec::new();
        for (path, text, want) in [
            ("x.ts", "import a from './a';", vec!["./a"]),
            (
                "x.ts",
                "import './side';\nimport'./tight'",
                vec!["./side", "./tight"],
            ),
            (
                "x.ts",
                "import Def, { a as b, type C } from \"../b\"",
                vec!["../b"],
            ),
            ("x.ts", "import * as ns from './n'", vec!["./n"]),
            ("x.ts", "import type { T } from '~/t/u';", vec!["~/t/u"]),
            (
                "x.ts",
                "import {\n  a, // the a\n  /* b */ b,\n} from './m';",
                vec!["./m"],
            ),
            ("x.ts", "export * from '@s/x/y';", vec!["@s/x/y"]),
            ("x.ts", "export * as n from './n';", vec!["./n"]),
            ("x.ts", "export { a, b as c } from './e';", vec!["./e"]),
            ("x.ts", "export type { T } from './t';", vec!["./t"]),
            ("x.ts", "export { from } from './f';", vec!["./f"]),
            ("x.ts", "import { from } from './g';", vec!["./g"]),
            (
                "x.ts",
                "\u{feff}\"use client\";\n// header\nimport a from './a'\nimport b from './b'",
                vec!["./a", "./b"],
            ),
            ("x.js", "#!/usr/bin/node\nrequire('./cli');", vec!["./cli"]),
            ("x.ts", "const m = load(import('./lazy'));", vec!["./lazy"]),
            (
                "x.ts",
                "void import(\"./opt\", { with: {} });",
                vec!["./opt"],
            ),
            ("x.js", "const a = require( './cjs' );", vec!["./cjs"]),
            ("x.cjs", "f(require('./in'));", vec!["./in"]),
            // Imports before the first byte the scan stops at count, none
            // after it.
            (
                "x.ts",
                "import a from './a';\nconst r = /x/;\nimport b from './b';",
                vec!["./a"],
            ),
            (
                "x.tsx",
                "import a from './a';\nconst p = <P>x</P>;\nimport './b';",
                vec!["./a"],
            ),
            (
                "x.js",
                "import a from './a';\nif (a < b) f();\nimport './b';",
                vec!["./a"],
            ),
            // No JSX in a `.ts`, `.mts` or `.cts` file: `<` goes on.
            (
                "x.ts",
                "const p: Promise<{ a: 1 }> = f();\nif (a < b) g();\nimport './b';",
                vec!["./b"],
            ),
            ("x.mts", "type A = B<C>;\nexport * from './c';", vec!["./c"]),
            // Templates are lexed through, their substitutions as code;
            // nothing inside one counts.
            (
                "x.ts",
                "const t = `a ${b({ c: 'd' })} ${`e${f}`} \\` import './x'`;\nimport './b';",
                vec!["./b"],
            ),
            ("x.ts", "log(`é\n${x}`);\nimport './b';", vec!["./b"]),
            ("x.ts", "const t = `${a / b}`;\nimport './b';", none.clone()),
            ("x.ts", "const t = `open ${x}\nimport './b';", none.clone()),
            ("x.tsx", "const t = `${<P/>}`;\nimport './b';", none.clone()),
            ("x.ts", "const h = a / 2;\nimport './a';", none.clone()),
            ("x.ts", "a-->b;\nimport './a';", none.clone()),
            ("x.ts", "const é = 1;\nimport './a';", none.clone()),
            ("x.ts", "\\u0061;\nimport './a';", none.clone()),
            ("x.ts", "};\nimport './a';", none.clone()),
            ("x.ts", "const s = 'open\nimport './a';", none.clone()),
            ("x.ts", "/* open\nimport './a';", none.clone()),
            ("x.ts", "// c\rimport './a';\nimport './b';", none.clone()),
            // JavaScript ends `'a` at the CR, so the import lies in the
            // string after `+`; a CR ends the scan.
            ("x.js", "x = 'a\r' + 'b'; import './a';\n", none.clone()),
            (
                "x.ts",
                "// c\u{2028}import './a';\nimport './b';",
                none.clone(),
            ),
            ("x.js", "#!/bin/sh\rrequire('./a');", none.clone()),
            // Not counted: no static form, a nested declaration, a member,
            // a private name, two arguments, `require` in TypeScript, an
            // escape, TypeScript's `import =`.
            ("x.ts", "import.meta.url;", none.clone()),
            ("x.ts", "import from './x';", none.clone()),
            ("x.ts", "declare module 'm' { import './a'; }", none.clone()),
            ("x.ts", "obj.\nimport('./a');", none.clone()),
            ("x.js", "obj . require('./a');", none.clone()),
            ("x.js", "this.#require('./a');", none.clone()),
            ("x.js", "require('./a', 0);", none.clone()),
            ("x.js", "require('./a',);", none.clone()),
            ("x.ts", "const a = require('./a');", none.clone()),
            ("x.ts", "import a from './a\\x';", none.clone()),
            ("x.ts", "import x = require('./ts');", none.clone()),
            (
                "x.ts",
                "const s = \"import './a'\"; // import './b'",
                none.clone(),
            ),
            ("x.ts", "", none.clone()),
        ] {
            assert_eq!(certain_imports(path, text), want, "{path}: {text:?}");
        }
        // Templates nested up to the bound are followed; one deeper stops
        // the scan, and a nesting far deeper does not exhaust the stack.
        let nested = |n: usize| {
            format!(
                "const t = {}x{};\nimport './b';",
                "`${".repeat(n),
                "}`".repeat(n)
            )
        };
        assert_eq!(
            certain_imports("x.ts", &nested(MAX_TEMPLATE_NESTING)),
            ["./b"]
        );
        assert!(certain_imports("x.ts", &nested(MAX_TEMPLATE_NESTING + 1)).is_empty());
        assert!(certain_imports("x.ts", &nested(200_000)).is_empty());
    }

    /// The fix side keeps a target only through a specifier resolving to
    /// exactly that one file, relative or an alias string the base version
    /// already used (ADR-091, D4).
    #[test]
    fn fix_side_keeps_unique_relative_or_same_alias() {
        let files: Vec<RelativePath> = [
            "apps/x.ts",
            "packages/lib/d.ts",
            "packages/ui/d.ts",
            "packages/lib/e.ts",
            "packages/a/x/d.ts",
            "packages/b/x/d.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let dropped = |before: &str, after: &str| -> Vec<String> {
            let change = modified_from("apps/x.ts", before, Some(after));
            dropped_targets(core::slice::from_ref(&change), &files, &files)
                .iter()
                .map(|p| String::from(p.as_str()))
                .collect()
        };
        let base = "import '@calcom/lib/e';\n";
        // The same alias string keeps it, a relative path to it too.
        assert!(dropped(base, "import '@calcom/lib/e';\n").is_empty());
        assert!(dropped(base, "import '../packages/lib/e';\n").is_empty());
        // Another alias string for the same file does not.
        assert_eq!(
            dropped(base, "import '@other/lib/e';\n"),
            ["packages/lib/e.ts"]
        );
        // A relative specifier that resolves to more than the target does
        // not keep it either: none here resolves to two, so an alias does.
        let base = "import '../packages/lib/d';\n";
        assert_eq!(dropped(base, "import '~/d';\n"), ["packages/lib/d.ts"]);
        // An alias string the base used that resolves to two files keeps
        // neither of them, though one is the target.
        let base = "import '../packages/a/x/d';\nimport '@s/x/d';\n";
        assert_eq!(dropped(base, "import '@s/x/d';\n"), ["packages/a/x/d.ts"]);
    }

    fn manifest(folder: &str, name: &str, maps: &[(&str, &str)], declares: &[&str]) -> Manifest {
        Manifest {
            folder: String::from(folder),
            name: (!name.is_empty()).then(|| String::from(name)),
            maps: maps
                .iter()
                .map(|(a, b)| (String::from(*a), String::from(*b)))
                .collect(),
            declares: declares.iter().map(|d| String::from(*d)).collect(),
            readable: true,
            ..Manifest::default()
        }
    }

    /// What a dropped specifier names over the base's manifests (ADR-091,
    /// D4; review run 3 of PR #336): the files, or nothing the probe can
    /// tell.
    #[test]
    fn resolve_import_table() {
        let files: Vec<RelativePath> = [
            "index.ts",
            "apps/web/lib/a.ts",
            "apps/web/src/e/a.ts",
            "atoms/lib/constants.ts",
            "packages/dates/entry.ts",
            "packages/dates/index.ts",
            "packages/lib/constants.ts",
            "packages/lib/index.ts",
            "packages/lib/tool/main.ts",
            "packages/testing/src/lib/mock.ts",
            "packages/ui/src/button.tsx",
            "packages/ui/src/index.ts",
            "packages/utils/client.ts",
            "packages/utils/client/enums.ts",
            "server/adapters/next.ts",
            "_gen/api.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let manifests = [
            manifest(
                "",
                "root",
                &[],
                &["react", "@prisma/client", "@trpc/server"],
            ),
            manifest(
                "packages/lib",
                "@c/lib",
                &[("", "./dist/index.js")],
                &["@c/day"],
            ),
            manifest("packages/lib/tool", "", &[("", "main.ts")], &[]),
            manifest("packages/dates", "@c/day", &[("", "./entry.ts")], &[]),
            manifest(
                "packages/testing",
                "@c/testing",
                &[("lib/*", "./src/lib/*"), ("m", "src/lib/mock.ts")],
                &[],
            ),
            manifest("packages/ui", "@u/ui", &[("*", "./src/*")], &[]),
            manifest("packages/utils", "plain", &[], &[]),
        ];
        let none: Vec<&str> = Vec::new();
        let unnamed = (none.clone(), false);
        let external = (none, true);
        let rows = |manifests: &[Manifest], rows: &[(&str, (Vec<&str>, bool))]| {
            for (spec, want) in rows {
                let (found, named) = resolve_import(
                    "apps/web/x.ts",
                    spec,
                    &files,
                    manifests,
                    &ModuleConfig::default(),
                );
                let found: Vec<&str> = found.into_iter().map(RelativePath::as_str).collect();
                assert_eq!((found, named), *want, "{spec}");
            }
        };
        rows(
            &manifests,
            &[
                // Relative: the path, the root, a package's folder.
                ("./lib/a", (vec!["apps/web/lib/a.ts"], true)),
                ("../..", (vec!["index.ts"], true)),
                (
                    "../../packages/lib/tool",
                    (vec!["packages/lib/tool/main.ts"], true),
                ),
                ("./generated", unnamed.clone()),
                ("../../../out", external.clone()),
                // A package by its name: its entry, a path in it, a map's.
                (
                    "@c/lib/constants",
                    (vec!["packages/lib/constants.ts"], true),
                ),
                ("@c/lib", (vec!["packages/lib/index.ts"], true)),
                ("@c/lib/tool", (vec!["packages/lib/tool/main.ts"], true)),
                (
                    "@c/day",
                    (
                        vec!["packages/dates/entry.ts", "packages/dates/index.ts"],
                        true,
                    ),
                ),
                (
                    "@c/testing/lib/mock",
                    (vec!["packages/testing/src/lib/mock.ts"], true),
                ),
                (
                    "@c/testing/m",
                    (vec!["packages/testing/src/lib/mock.ts"], true),
                ),
                ("@u/ui/button", (vec!["packages/ui/src/button.tsx"], true)),
                ("plain/client", (vec!["packages/utils/client.ts"], true)),
                ("@c/lib/gone", unnamed.clone()),
                ("@u/ui", unnamed.clone()),
                // Not a longer name that starts alike.
                ("@c/libconstants", unnamed.clone()),
                // Aliases: every file that ends in one.
                (
                    "@lib/a",
                    (vec!["apps/web/lib/a.ts", "apps/web/src/e/a.ts"], true),
                ),
                (
                    "~/lib/constants",
                    (
                        vec!["atoms/lib/constants.ts", "packages/lib/constants.ts"],
                        true,
                    ),
                ),
                ("@/button", (vec!["packages/ui/src/button.tsx"], true)),
                (
                    "$e/a",
                    (vec!["apps/web/lib/a.ts", "apps/web/src/e/a.ts"], true),
                ),
                ("_gen/api", (vec!["_gen/api.ts"], true)),
                ("$button", (vec!["packages/ui/src/button.tsx"], true)),
                ("@button", (vec!["packages/ui/src/button.tsx"], true)),
                // A Node subpath import is the repository's own and maps
                // only through a manifest's `imports`: nothing, even where
                // a file ends alike.
                ("#e/a", unnamed.clone()),
                ("#button", unnamed.clone()),
                ("#ui", unnamed.clone()),
                ("~/gone", unnamed.clone()),
                ("@x/gone", unnamed.clone()),
                // A bare path, and what is external.
                ("src/e/a", (vec!["apps/web/src/e/a.ts"], true)),
                ("react", external.clone()),
                ("fs/promises", external.clone()),
                ("client", external.clone()),
                ("@prisma/client", external.clone()),
                (
                    "@prisma/client/enums",
                    (vec!["packages/utils/client/enums.ts"], true),
                ),
                ("@trpc/server/adapters/none", external.clone()),
                (
                    "@trpc/server/adapters/next",
                    (vec!["server/adapters/next.ts"], true),
                ),
                ("node:fs", external.clone()),
                ("https://x/lib/a.ts", external.clone()),
                ("/lib/a", external.clone()),
                ("", external.clone()),
            ],
        );
        // No package counts as declared once a manifest could not be read.
        let mut broken = Vec::from(manifests);
        broken.push(Manifest::default());
        rows(
            &broken,
            &[
                ("@prisma/client", (vec!["packages/utils/client.ts"], true)),
                ("@trpc/react", unnamed),
                ("react", external),
            ],
        );
    }

    /// Review run 3 of PR #336, finding 1, on Cal.diy's shapes: (a) an
    /// alias that matches two files, (b) an `import()` in a template, (c) a
    /// package's name, and what a fix may drop at no cost or not at all.
    #[test]
    fn review3_dropped_specifiers() {
        let types = "packages/features/bookings/Booker/types.ts";
        let auth = "packages/features/auth/lib/next-auth-options.ts";
        let files: Vec<RelativePath> = [
            types,
            auth,
            "packages/features/auth/lib/signJwt.ts",
            "packages/lib/timeZones.ts",
            "packages/platform/atoms/src/lib/timeZones.ts",
            "packages/prisma/index.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let cal = [
            manifest("packages/lib", "@calcom/lib", &[], &[]),
            manifest(
                "packages/prisma",
                "@calcom/prisma",
                &[("", "index.ts")],
                &["zod"],
            ),
        ];
        let dropped = |at: &str, before: &str, after: &str, manifests: &[Manifest]| {
            let change = modified_from(at, before, Some(after));
            let changes = core::slice::from_ref(&change);
            let got = super::dropped_targets(
                changes,
                &files,
                &files,
                manifests,
                &ModuleConfig::default(),
            );
            let targets: Vec<String> = got
                .targets
                .iter()
                .map(|t| String::from(t.as_str()))
                .collect();
            (targets, got.unnamed)
        };
        let some = |targets: &[&str]| -> (Vec<String>, bool) {
            (targets.iter().map(|t| String::from(*t)).collect(), false)
        };
        let zones = "import type { Z } from \"@calcom/lib/timeZones\";\n";
        assert_eq!(
            dropped(types, zones, "export type Z = string;\n", &cal),
            some(&["packages/lib/timeZones.ts"])
        );
        assert_eq!(
            dropped(types, zones, "export type Z = string;\n", &[]),
            some(&[
                "packages/lib/timeZones.ts",
                "packages/platform/atoms/src/lib/timeZones.ts"
            ])
        );
        // The same string stays: nothing dropped, though it matches two.
        assert_eq!(
            dropped(types, zones, &format!("{zones}x;\n"), &[]),
            some(&[])
        );
        let call = "f(`t=${encodeURIComponent((import(\"./signJwt\")).default(p))}`);\n";
        assert_eq!(
            dropped(auth, call, "f(p);\n", &cal),
            some(&["packages/features/auth/lib/signJwt.ts"])
        );
        let prisma = "import prisma from \"@calcom/prisma\";\n";
        assert_eq!(
            dropped(types, prisma, "", &cal),
            some(&["packages/prisma/index.ts"])
        );
        // A relative path to the one file keeps it.
        assert_eq!(
            dropped(
                types,
                prisma,
                "import prisma from \"../../../prisma\";\n",
                &cal
            ),
            some(&[])
        );
        // External packages cost nothing; a workspace path with no file is
        // unnamed; a file that is no script imports nothing.
        assert_eq!(dropped(types, "import z from 'zod';", "", &cal), some(&[]));
        let enums = "import { E } from \"@calcom/prisma/enums\";\n";
        assert_eq!(dropped(types, enums, "", &cal), (Vec::new(), true));
        // A named drop after an unnamed one, in a file or a later file,
        // leaves the probe inconclusive (QA mutant K9).
        let timezones = || vec![String::from("packages/lib/timeZones.ts")];
        for both in [format!("{enums}{zones}"), format!("{zones}{enums}")] {
            assert_eq!(dropped(types, &both, "", &cal), (timezones(), true));
        }
        let changes = [
            modified_from(auth, enums, Some("")),
            modified_from(types, zones, Some("")),
        ];
        let got = super::dropped_targets(&changes, &files, &files, &cal, &ModuleConfig::default());
        assert_eq!((got.targets.len(), got.unnamed), (1, true));
        assert_eq!(dropped("README.md", prisma, "", &cal), some(&[]));
        // The manifests are needed only for a dropped string.
        let needs = |before: &str, after: &str| {
            drops_a_specifier(&[modified_from(types, before, Some(after))])
        };
        assert!(needs(prisma, ""));
        assert!(!needs(prisma, &format!("{prisma}x;\n")));
        assert!(!needs("", prisma));
    }

    /// Review run 3 of PR #336, finding 2: a relative specifier of the fix
    /// keeps a file only when it may load no other, so a shortened one that
    /// matches two keeps neither, and neither does one of two kept strings.
    #[test]
    fn shortened_specifiers_keep_nothing_they_share() {
        let files: Vec<RelativePath> = ["lib/x.ts", "lib/a.ts", "lib/a/index.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        for (before, after, want) in [
            (
                "import './a/index';",
                "import './a';",
                vec!["lib/a/index.ts"],
            ),
            (
                "import './a';\nimport './a/index';",
                "import './a';",
                vec!["lib/a/index.ts"],
            ),
            // `./a/index` names one file, so only the other is dropped.
            ("import './a';", "import './a/index';", vec!["lib/a.ts"]),
            ("import './a';", "import './a.js';", vec!["lib/a/index.ts"]),
        ] {
            let change = modified_from("lib/x.ts", before, Some(after));
            let got = dropped_targets(core::slice::from_ref(&change), &files, &files);
            let got: Vec<&str> = got.iter().map(RelativePath::as_str).collect();
            assert_eq!(got, want, "{before} -> {after}");
        }
    }

    /// Every dropped target the place rules take gets a pod, none sampled;
    /// one more than the free slots, or a target left when the reads run
    /// out, is `Over` (ADR-091, D4 and D5).
    #[test]
    fn dropped_pods_fit_or_are_over() {
        let dropped: Vec<RelativePath> =
            ["a.ts", "c.json", "d.ts"].iter().map(|p| path(p)).collect();
        let take = |p: &RelativePath, content: &[u8]| {
            unchanged_place(
                p,
                content,
                &BOTH,
                Family::TypeScript,
                &path("t.test.ts"),
                &[],
            )
        };
        let covered = |p: &RelativePath| covers(p, &BOTH, Family::TypeScript);
        let read = |_: &RelativePath| -> Result<Option<Vec<u8>>, ()> { Ok(Some(b"x;\n".to_vec())) };
        // a and d take the rules; c is no family file and is not read.
        let (pods, reads) =
            dropped_pods(&dropped, 2, 10, read, take, covered, None).expect("no error");
        let DroppedPods::Fit(got, _) = pods else {
            panic!("fits")
        };
        assert_eq!(
            got.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(),
            ["a.ts", "d.ts"]
        );
        assert_eq!(reads, 2);
        // One free slot: over at the second taken target.
        assert_eq!(
            dropped_pods(&dropped, 1, 10, read, take, covered, None).expect("no error"),
            (DroppedPods::Over, 2)
        );
        assert_eq!(
            dropped_pods(&dropped, 0, 10, read, take, covered, None).expect("no error"),
            (DroppedPods::Over, 1)
        );
        // The bound ends with d unread: over, though it would fit.
        assert_eq!(
            dropped_pods(&dropped, 4, 1, read, take, covered, None).expect("no error"),
            (DroppedPods::Over, 1)
        );
        // Exactly the bound: fits.
        assert!(matches!(
            dropped_pods(&dropped, 4, 2, read, take, covered, None).expect("no error"),
            (DroppedPods::Fit(_, _), 2)
        ));
        // Nothing dropped: no read, whatever is free.
        assert_eq!(
            dropped_pods(&[], 0, 0, read, take, covered, None).expect("no error"),
            (DroppedPods::Fit(Vec::new(), Vec::new()), 0)
        );
        // A read error ends it.
        let fail = |_: &RelativePath| -> Result<Option<Vec<u8>>, ()> { Err(()) };
        assert!(dropped_pods(&dropped, 4, 10, fail, take, covered, None).is_err());
    }

    /// Declaration files are resolution candidates (review run 2 of PR
    /// #336): `tsc` tries `stem.d.ts` after `stem.ts` and `stem.tsx` and
    /// before `stem.js` and the folder's index, and in place of a `.js`,
    /// `.jsx`, `.mjs` or `.cjs` name.
    #[test]
    fn resolve_specifier_finds_declarations() {
        let files: Vec<RelativePath> = [
            "lib/y.d.ts",
            "lib/z/index.d.ts",
            "lib/e.d.mts",
            "lib/c.d.cts",
            "lib/j.d.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        for (spec, want) in [
            ("./y", "lib/y.d.ts"),
            ("./y.d.ts", "lib/y.d.ts"),
            ("./z", "lib/z/index.d.ts"),
            ("./e", "lib/e.d.mts"),
            ("./e.mjs", "lib/e.d.mts"),
            ("./c.cjs", "lib/c.d.cts"),
            ("./j.js", "lib/j.d.ts"),
            ("./j.jsx", "lib/j.d.ts"),
            ("@s/lib/y", "lib/y.d.ts"),
        ] {
            let got: Vec<&str> = resolve_specifier("lib/x.ts", spec, &files)
                .into_iter()
                .map(RelativePath::as_str)
                .collect();
            assert_eq!(got, [want], "{spec}");
        }
    }

    /// A file the fix adds can take `tsc`'s resolution away from an
    /// unchanged file with no import line changing (review run 2 of PR
    /// #336): every unchanged file that is another candidate name of a
    /// stem the added path is a candidate name of counts as dropped, in
    /// either order of precedence; a removal moves no unchanged file's
    /// resolution, and a sibling the fix changes or removes is none.
    #[test]
    fn added_files_shadow_their_siblings() {
        let base = [
            "lib/x.ts",
            "lib/y/index.ts",
            "lib/w.js",
            "lib/v.d.ts",
            "lib/k.tsx",
        ];
        let dropped = |changes: &[Change]| -> Vec<String> {
            let base_files: Vec<RelativePath> = base.iter().map(|p| path(p)).collect();
            let mut fix_files: Vec<RelativePath> = base_files
                .iter()
                .filter(|p| {
                    !changes
                        .iter()
                        .any(|c| c.path == p.as_str() && c.after.is_none())
                })
                .cloned()
                .collect();
            for c in changes {
                if c.before.is_none() && c.after.is_some() {
                    fix_files.push(path(&c.path));
                }
            }
            dropped_targets(changes, &base_files, &fix_files)
                .iter()
                .map(|p| String::from(p.as_str()))
                .collect()
        };
        let added = |p: &str| changed(p, None, entry(EntryKind::File, b"export {};\n"));
        let none: Vec<&str> = Vec::new();
        for (path, want) in [
            ("lib/y.ts", vec!["lib/y/index.ts"]),
            ("lib/y.tsx", vec!["lib/y/index.ts"]),
            ("lib/y.d.ts", vec!["lib/y/index.ts"]),
            ("lib/y.js", vec!["lib/y/index.ts"]),
            ("lib/y/index.tsx", vec!["lib/y/index.ts"]),
            ("lib/w.ts", vec!["lib/w.js"]),
            ("lib/w/index.ts", vec!["lib/w.js"]),
            ("lib/v.ts", vec!["lib/v.d.ts"]),
            ("lib/k.ts", vec!["lib/k.tsx"]),
            ("lib/q.ts", none.clone()),
            ("lib/y/other.ts", none.clone()),
        ] {
            assert_eq!(dropped(&[added(path)]), want, "{path}");
        }
        // An added link takes the resolution as a file does.
        let link = changed("lib/y.ts", None, entry(EntryKind::Symlink, b"../z.ts"));
        assert_eq!(dropped(&[link]), ["lib/y/index.ts"]);
        // The sibling changed or removed by the fix is no unchanged file.
        let touched = changed(
            "lib/y/index.ts",
            entry(EntryKind::File, b"export {};\n"),
            entry(EntryKind::File, b"export const a = 1;\n"),
        );
        assert!(dropped(&[added("lib/y.ts"), touched]).is_empty());
        let gone = changed("lib/y/index.ts", entry(EntryKind::File, b""), None);
        assert!(dropped(&[added("lib/y.ts"), gone]).is_empty());
        // A removal shadows nothing.
        let removed = changed("lib/k.tsx", entry(EntryKind::File, b""), None);
        assert!(dropped(&[removed]).is_empty());
        // An alias resolves by a suffix of two components or more, so an
        // added file that ends in one takes it from every base file that
        // does; one component is no alias.
        let files: Vec<RelativePath> = ["packages/lib/date.ts", "date.ts", "a/b/web.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        let shadow = |p: &str| -> Vec<String> {
            let change = changed(p, None, entry(EntryKind::File, b""));
            dropped_targets(core::slice::from_ref(&change), &files, &files)
                .iter()
                .map(|t| String::from(t.as_str()))
                .collect()
        };
        assert_eq!(shadow("apps/web/lib/date.ts"), ["packages/lib/date.ts"]);
        assert_eq!(shadow("lib/date/index.tsx"), ["packages/lib/date.ts"]);
        assert_eq!(shadow("date.d.ts"), ["date.ts"]);
        assert_eq!(shadow("b/web.ts"), ["a/b/web.ts"]);
        assert!(shadow("apps/web/date.ts").is_empty());
        assert!(shadow("web.ts").is_empty());
        // A base link made a file takes the resolution as an added one.
        let made = changed(
            "lib/y.ts",
            entry(EntryKind::Symlink, b"nowhere"),
            entry(EntryKind::File, b""),
        );
        assert_eq!(dropped(&[made]), ["lib/y/index.ts"]);
    }

    /// A script or a link the fix adds beneath a folder named as a package
    /// scope may take that package's import (review run 2 of PR #336;
    /// `tsc` 5.9.3 under `baseUrl`).
    #[test]
    fn package_names_are_taken_beneath_a_scope_folder() {
        let file = || entry(EntryKind::File, b"");
        let link = || entry(EntryKind::Symlink, b"x");
        for (path, before, after, want) in [
            ("apps/web/@s/lib.ts", None, file(), true),
            ("apps/web/@s/lib/index.d.ts", None, file(), true),
            ("@s/lib/date.js", None, file(), true),
            ("apps/node_modules/@s/lib/a.ts", None, file(), true),
            ("apps/web/@s/lib", None, link(), true),
            ("apps/web/@s", None, link(), true),
            ("apps/web/@s/lib.ts", link(), file(), true),
            // Modified or removed, no script, no scope folder.
            ("apps/web/@s/lib.ts", file(), file(), false),
            ("apps/web/@s/lib.ts", file(), None, false),
            ("apps/web/@s/notes.md", None, file(), false),
            ("apps/web/@s.ts", None, file(), false),
            ("apps/web/a@s/lib.ts", None, file(), false),
            ("apps/web/lib.ts", None, file(), false),
            ("apps/web/lib", None, link(), false),
        ] {
            let change = changed(path, before, after);
            assert_eq!(takes_a_package_name(&[change]), want, "{path}");
        }
    }

    /// A relative specifier that resolves to several files on the base
    /// drops each when the fix stops importing it, and keeps each when the
    /// fix keeps it (review run 2 of PR #336): which of them `tsc` reads
    /// depends on its resolution mode.
    #[test]
    fn ambiguous_relative_targets_drop_together() {
        let files: Vec<RelativePath> = ["lib/x.ts", "lib/y.ts", "lib/y/index.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        let dropped = |after: &str| -> Vec<String> {
            let change = modified_from("lib/x.ts", "import { h } from './y';\n", Some(after));
            dropped_targets(core::slice::from_ref(&change), &files, &files)
                .iter()
                .map(|p| String::from(p.as_str()))
                .collect()
        };
        assert_eq!(dropped(""), ["lib/y.ts", "lib/y/index.ts"]);
        assert!(dropped("import { h } from './y';\n").is_empty());
        assert_eq!(dropped("import { h } from './y/index';\n"), ["lib/y.ts"]);
    }

    /// A dropped target of a probed check's family that the place rules
    /// refuse, or that reads as no file, makes the probe inconclusive
    /// (review run 2 of PR #336): it opens no pod for it, and the targets
    /// after it are not read.
    #[test]
    fn unplantable_dropped_targets_are_unplantable() {
        let take = |p: &RelativePath, content: &[u8]| {
            unchanged_place(
                p,
                content,
                &BOTH,
                Family::TypeScript,
                &path("t.test.ts"),
                &[path("tools")],
            )
        };
        let covered = |p: &RelativePath| covers(p, &BOTH, Family::TypeScript);
        let read = |p: &RelativePath| -> Result<Option<Vec<u8>>, ()> {
            Ok(match p.as_str() {
                "gone.ts" => None,
                "token.ts" => Some(b"// eslint-disable-next-line\nx;\n".to_vec()),
                "expect.ts" => Some(b"// @ts-expect-error legacy\nx;\n".to_vec()),
                "binary.ts" => Some(b"\xff\n".to_vec()),
                "big.ts" => Some(vec![b'x'; MAX_PLACE_BYTES]),
                _ => Some(b"x;\n".to_vec()),
            })
        };
        for refused in [
            "gone.ts",
            "token.ts",
            "expect.ts",
            "binary.ts",
            "big.ts",
            "types.d.ts",
            ".hidden/a.ts",
            "a.config.ts",
            "tools/gen.ts",
            "t.test.ts",
        ] {
            let dropped: Vec<RelativePath> =
                ["a.ts", refused, "z.ts"].iter().map(|p| path(p)).collect();
            assert_eq!(
                dropped_pods(&dropped, 4, 10, read, take, covered, None).expect("no error"),
                (DroppedPods::Unplantable, 2),
                "{refused}"
            );
        }
        // A file of no probed check's family is no target of theirs and
        // is not read; a `.js` file is one only for the lint here.
        let dropped: Vec<RelativePath> = ["a.css", "b.json", "c.js"]
            .iter()
            .map(|p| path(p))
            .collect();
        let typecheck = |p: &RelativePath| covers(p, &[CodeCheck::Typecheck], Family::TypeScript);
        assert_eq!(
            dropped_pods(&dropped, 4, 10, read, take, typecheck, None).expect("no error"),
            (DroppedPods::Fit(Vec::new(), Vec::new()), 0)
        );
        let (pods, reads) =
            dropped_pods(&dropped, 4, 10, read, take, covered, None).expect("no error");
        assert_eq!(reads, 1);
        assert!(matches!(pods, DroppedPods::Fit(ref got, _) if got.len() == 1));
    }

    /// Review run 1 of PR #336: a fix's version that the lexer can be made
    /// to read as importing a target keeps nothing. Each decoy text holds
    /// the target's specifier where the broad scan of
    /// [`import_specifiers`] takes it as an import and JavaScript does not,
    /// so the target stays dropped.
    #[test]
    fn decoys_in_the_fix_keep_nothing() {
        let tree =
            |names: &[&str]| -> Vec<RelativePath> { names.iter().map(|p| path(p)).collect() };
        // `./a.js` also names `src/a.ts`, so each kind gets its own tree.
        let ts = tree(&["src/a.ts", "src/x.ts"]);
        let js = tree(&["src/a.js", "src/x.js", "src/x.jsx"]);
        for (at, before, decoy) in [
            // A regular expression: `/'/` opens a "string" for the lexer.
            (
                "src/x.js",
                "require('./a.js');\n",
                "export const h = /'/, n = 'from \"./a.js\"';\n",
            ),
            (
                "src/x.ts",
                "import './a';\n",
                "const h = /'/, n = 'from \"./a\"';\n",
            ),
            // JSX text.
            (
                "src/x.jsx",
                "import './a.js';\n",
                "export const P = () => <p>from \"./a.js\"</p>;\n",
            ),
            // A template nested in a substitution.
            (
                "src/x.ts",
                "import './a';\n",
                "const t = `${`import \"./a\"`}`;\n",
            ),
            // A string continued over CR LF, which the lexer ends at LF.
            (
                "src/x.js",
                "require('./a.js');\n",
                "const s = 'x\\\r\nimport \"./a.js\"';\n",
            ),
            // A line comment JavaScript ends at a lone CR, before a
            // template the lexer never sees open.
            (
                "src/x.js",
                "require('./a.js');\n",
                "// c\rconst t = `\nimport \"./a.js\"\n`;\n",
            ),
            // A member and a private name called `require`, a call with two
            // arguments, none of which `tsc` loads.
            (
                "src/x.js",
                "require('./a.js');\n",
                "obj.\nrequire('./a.js');\n",
            ),
            (
                "src/x.js",
                "require('./a.js');\n",
                "class C { #require(p) {} m() { this.#require('./a.js'); } }\n",
            ),
            (
                "src/x.js",
                "require('./a.js');\n",
                "require('./a.js', 0);\n",
            ),
            // `require` in TypeScript loads nothing for `tsc`.
            ("src/x.ts", "import './a';\n", "const a = require('./a');\n"),
        ] {
            let change = modified_from(at, before, Some(decoy));
            let (files, target) = if at == "src/x.ts" {
                (&ts, "src/a.ts")
            } else {
                (&js, "src/a.js")
            };
            // Without the decoy the target is dropped.
            let plain = modified_from(at, before, Some(""));
            assert_eq!(
                dropped_targets(core::slice::from_ref(&plain), files, files).len(),
                1,
                "{at}"
            );
            assert_eq!(
                dropped_targets(core::slice::from_ref(&change), files, files)
                    .iter()
                    .map(RelativePath::as_str)
                    .collect::<Vec<_>>(),
                [target],
                "{at}: {decoy:?}"
            );
        }
    }

    /// The Cal.diy shape of review run 1 of PR #336: an app handler is the
    /// one importer of a feature file through an alias; the fix removes the
    /// import and adds a decoy line with the same specifier. The target
    /// stays dropped.
    #[test]
    fn alias_decoy_in_a_handler_keeps_nothing() {
        let handler = "apps/web/app/api/auth/signup/handlers/calcomSignupHandler.ts";
        let target = "packages/features/auth/lib/getLocaleFromRequest.ts";
        let files: Vec<RelativePath> = [handler, target, "packages/lib/other.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        let spec = "@calcom/features/auth/lib/getLocaleFromRequest";
        let before = format!(
            "import other from \"@calcom/lib/other\";\nimport {{ getLocaleFromRequest }} from \"{spec}\";\n\nexport default function handler() {{\n  return other(getLocaleFromRequest());\n}}\n"
        );
        let removed = "import other from \"@calcom/lib/other\";\n\nexport default function handler() {\n  return other(\"en\");\n}\n";
        let decoy =
            format!("{removed}export const importHint = /'/, importNote = 'from \"{spec}\"';\n");
        for after in [String::from(removed), decoy] {
            let change = modified_from(handler, &before, Some(&after));
            assert_eq!(
                dropped_targets(core::slice::from_ref(&change), &files, &files)
                    .iter()
                    .map(RelativePath::as_str)
                    .collect::<Vec<_>>(),
                [target],
                "{after:?}"
            );
        }
    }

    /// The scan order is a permutation, fixed per id, and differs by id
    /// (ADR-091, D4).
    #[test]
    fn scan_order_is_a_permutation() {
        let paths: Vec<RelativePath> = (0..50).map(|k| path(&format!("src/f{k}.ts"))).collect();
        let mut firsts = Vec::new();
        for k in 0..40 {
            let id = format!("run-{k}");
            let order = scan_order(&id, &paths);
            assert_eq!(order, scan_order(&id, &paths), "replays alike");
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..50).collect::<Vec<_>>(), "{id}");
            firsts.push(order[0]);
        }
        firsts.sort_unstable();
        firsts.dedup();
        assert!(firsts.len() > 10, "the first file varies with the id");
        assert!(scan_order("x", &[]).is_empty());
    }

    /// An added place beneath a file, a symlink or a gitlink of the base
    /// has no base side; beneath folders only, it is absent (ADR-091, D1).
    #[test]
    fn added_under_a_base_entry_is_not_plantable() {
        use CodeCheck::Lint;
        let add = |p: &str| changed(p, None, entry(EntryKind::File, b"a;\n"));
        for (others, files, want) in [
            (vec![], vec!["src/x.js"], BaseSide::Absent),
            (vec!["lib"], vec![], BaseSide::NotPlantable),
            (vec!["lib/deep"], vec![], BaseSide::NotPlantable),
            (vec![], vec!["lib"], BaseSide::NotPlantable),
            (vec!["libx"], vec!["lib.js"], BaseSide::Absent),
        ] {
            let mut base = tree(&files);
            base.others = others
                .iter()
                .map(|o| crate::path::TreePath::from(path(o)))
                .collect();
            let got = fix_places(
                &[add("lib/deep/new.js")],
                &tree(&["lib/deep/new.js"]),
                &base,
                &[Lint],
                &path(TEST),
                &[],
            );
            assert_eq!(got.places.len(), 1, "{others:?} {files:?}");
            assert_eq!(got.places[0].base, want, "{others:?} {files:?}");
        }
    }

    /// An unchanged file takes the place rules (ADR-091, D4): never the
    /// reproduction test, a runner path, a suppression token or a file at
    /// the size bound with its plants; the checks of its family.
    #[test]
    fn unchanged_pool_takes_place_rules() {
        use CodeCheck::{Lint, Typecheck};
        let runner = [path("tools")];
        let take = |p: &str, content: &[u8], family: Family| {
            unchanged_place(&path(p), content, &BOTH, family, &path(TEST), &runner)
                .map(|u| u.checks)
        };
        assert_eq!(
            take("src/a.ts", b"a;\n", Family::TypeScript),
            Some(vec![Lint, Typecheck])
        );
        assert_eq!(
            take("src/a.js", b"a;\n", Family::TypeScript),
            Some(vec![Lint])
        );
        assert_eq!(
            take("src/a.js", b"a;\n", Family::TypeScriptAndJavaScript),
            Some(vec![Lint, Typecheck])
        );
        assert_eq!(take(TEST, b"a;\n", Family::TypeScript), None);
        assert_eq!(take("tools/a.ts", b"a;\n", Family::TypeScript), None);
        assert_eq!(take("src/a.d.ts", b"a;\n", Family::TypeScript), None);
        assert_eq!(take("src/a.json", b"{}\n", Family::TypeScript), None);
        assert_eq!(
            take("src/a.ts", b"// @ts-nocheck\n", Family::TypeScript),
            None
        );
        assert_eq!(take("src/a.ts", b"\xff\n", Family::TypeScript), None);
        let lf = |n: usize| format!("{}\n", "a".repeat(n - 1));
        let added = planted_with(&lf(1_000), &BOTH).len() - 1_000;
        let fits = MAX_PLACE_BYTES - 1 - added;
        assert!(take("src/a.ts", lf(fits).as_bytes(), Family::TypeScript).is_some());
        assert_eq!(
            take("src/a.ts", lf(fits + 1).as_bytes(), Family::TypeScript),
            None
        );
        let got = unchanged_place(
            &path("src/a.ts"),
            b"a;\n",
            &[Lint],
            Family::TypeScript,
            &path(TEST),
            &runner,
        )
        .expect("a place");
        assert_eq!(got.base, BaseSide::Regular("a;\n".into()));
        assert_eq!(got.content, "a;\n");
        // The scan's candidates: unchanged, by path and family, not read.
        let t = tree(&[
            "src/a.ts",
            "src/b.ts",
            "src/c.js",
            "tools/t.ts",
            TEST,
            "x.md",
        ]);
        let changes = [modified("src/b.ts", b"b;\n")];
        let names =
            |v: Vec<RelativePath>| -> Vec<String> { v.iter().map(|p| p.as_str().into()).collect() };
        assert_eq!(
            names(unchanged_candidates(
                &t,
                &changes,
                &BOTH,
                &path(TEST),
                &runner
            )),
            ["src/a.ts", "src/c.js"]
        );
        assert_eq!(
            names(unchanged_candidates(
                &t,
                &changes,
                &[Typecheck],
                &path(TEST),
                &runner
            )),
            ["src/a.ts"]
        );
    }

    /// The importer scan reads at most its bound, counts a file it cannot
    /// read, and takes the first importer in the id's order (ADR-091, D4).
    #[test]
    fn importer_scan_stops_at_its_bound() {
        let candidates: Vec<RelativePath> =
            (0..20).map(|k| path(&format!("src/f{k}.ts"))).collect();
        let changed = [path("src/target.ts")];
        let order = scan_order("id", &candidates);
        // Only the file read last within a bound of 5 imports the target.
        let importer = candidates[order[4]].clone();
        let take = |p: &RelativePath, c: &[u8]| {
            unchanged_place(p, c, &BOTH, Family::TypeScript, &path(TEST), &[])
        };
        for (bound, found, reads) in [(5, true, 5), (4, false, 4), (0, false, 0), (100, true, 5)] {
            let mut seen = Vec::new();
            let got = first_importer::<()>(
                &candidates,
                "id",
                &changed,
                bound,
                |p| {
                    seen.push(p.clone());
                    if *p == candidates[order[1]] {
                        return Ok(None);
                    }
                    Ok(Some(if *p == importer {
                        b"import t from './target';\n".to_vec()
                    } else {
                        b"import x from './other';\n".to_vec()
                    }))
                },
                take,
            )
            .expect("no error");
            assert_eq!(got.1, reads, "bound {bound}");
            assert_eq!(seen.len(), reads, "bound {bound}");
            assert_eq!(
                got.0.map(|u| u.path),
                found.then(|| importer.clone()),
                "bound {bound}"
            );
        }
        // A read error ends the scan.
        let err = first_importer(&candidates, "id", &changed, 10, |_| Err("e"), take);
        assert_eq!(err.map(|_| ()), Err("e"));
    }

    // ------------------------------------- #347: the module configuration ---

    /// A configuration of `paths` entries (targets from the root) and
    /// `baseUrl`s.
    fn module_config(paths: &[(&str, &[&str])], base_urls: &[&str]) -> ModuleConfig {
        ModuleConfig {
            paths: paths
                .iter()
                .map(|(k, t)| {
                    (
                        String::from(*k),
                        t.iter().map(|x| String::from(*x)).collect(),
                    )
                })
                .collect(),
            base_urls: base_urls.iter().map(|b| String::from(*b)).collect(),
            gap: None,
            gap_scopes: Vec::new(),
        }
    }

    /// What a specifier names through the configuration (ADR-101 D1): a
    /// `paths` key exact or with one `*` (an empty capture included), every
    /// target, the same key in two configurations as a union; a bare name
    /// under a `baseUrl`; never a relative or absolute specifier; a target
    /// above the root or a look-alike key names nothing; a key `*` costs
    /// nothing for an external name with no file.
    #[test]
    fn resolve_import_reads_paths_table() {
        let files: Vec<RelativePath> = [
            "apps/web/config.ts",
            "apps/web/modules/a.ts",
            "packages/constants/index.ts",
            "packages/features/a.ts",
            "packages/utils/index.ts",
            "src/x/index.ts",
            "src/s.ts",
            "src/s*.ts",
            "src/ui/b.ts",
            "gen/ui/b.ts",
            "lib/r.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let manifests = [manifest(
            "packages/utils",
            "@p/utils",
            &[("", "./index.ts")],
            &[],
        )];
        let config = module_config(
            &[
                ("@p/utils", &["packages/atoms/../constants/index.ts"]),
                ("~/*", &["apps/web/modules/*"]),
                ("~/*", &["packages/features/./*"]),
                ("parts/*", &["src/ui/*", "gen/ui/*"]),
                ("@x/*", &["src/x/*"]),
                ("@s*", &["src/s*"]),
                ("up/*", &["../../../*"]),
                ("～/*", &["lib/*"]),
                ("~\u{200b}/*", &["lib/*"]),
                ("*", &["vendor/*"]),
            ],
            &["apps/web"],
        );
        let none: Vec<&str> = Vec::new();
        for (importer, spec, want) in [
            // A declared package mapped elsewhere: both.
            (
                "packages/atoms/x.ts",
                "@p/utils",
                (
                    vec!["packages/utils/index.ts", "packages/constants/index.ts"],
                    true,
                ),
            ),
            // The same key in two configurations: the union.
            (
                "apps/web/x.ts",
                "~/a",
                (
                    vec!["apps/web/modules/a.ts", "packages/features/a.ts"],
                    true,
                ),
            ),
            // Two targets.
            (
                "app/x.ts",
                "parts/b",
                (vec!["src/ui/b.ts", "gen/ui/b.ts"], true),
            ),
            // An empty capture: the target with nothing put in, and with
            // its `*` as written, as `tsc` reads it. `@x/` names no file by
            // the rules, so the hit leaves it unnamed (review run 1 of PR
            // #367, finding 5).
            ("app/x.ts", "@x/", (vec!["src/x/index.ts"], false)),
            ("app/x.ts", "@s", (vec!["src/s.ts", "src/s*.ts"], true)),
            // A bare name under a baseUrl, and one with no file there.
            (
                "apps/web/x.ts",
                "config",
                (vec!["apps/web/config.ts"], true),
            ),
            ("apps/web/x.ts", "react", (none.clone(), true)),
            // Above the root: nothing.
            ("app/x.ts", "up/r", (none.clone(), true)),
            // Look-alike keys do not match `~/r`, which falls to the end
            // rule (one component, nothing ends in `r`).
            ("app/x.ts", "~/r", (vec!["lib/r.ts"], true)),
            // Relative and absolute specifiers never go through `paths`.
            ("app/x.ts", "./config", (none.clone(), false)),
            ("app/x.ts", "/config", (none.clone(), true)),
        ] {
            let (found, named) = resolve_import(importer, spec, &files, &manifests, &config);
            let found: Vec<&str> = found.into_iter().map(RelativePath::as_str).collect();
            assert_eq!((found, named), want, "{importer} {spec}");
        }
    }

    /// Review run 1 of PR #367, finding 5: a `paths` or `baseUrl` hit adds
    /// its files but names nothing the rules left unnamed (a subpath setup
    /// generates in a workspace package); what the rules name, or call
    /// external, stays named.
    #[test]
    fn config_hit_keeps_the_rules_unnamed() {
        let files: Vec<RelativePath> = [
            "apps/web/x.ts",
            "packages/db/index.ts",
            "packages/db/src/enums.ts",
            "gen/enums.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let manifests = [manifest(
            "packages/db",
            "@acme/db",
            &[("", "./index.ts")],
            &["react"],
        )];
        let config = module_config(
            &[
                ("@acme/db/*", &["packages/db/src/*"]),
                ("react/*", &["gen/*"]),
            ],
            &["gen"],
        );
        let none: Vec<&str> = Vec::new();
        for (spec, rules, with_config) in [
            (
                "@acme/db/enums",
                (none.clone(), false),
                (vec!["packages/db/src/enums.ts"], false),
            ),
            (
                "@acme/db",
                (vec!["packages/db/index.ts"], true),
                (vec!["packages/db/index.ts"], true),
            ),
            (
                "react/enums",
                (none.clone(), true),
                (vec!["gen/enums.ts"], true),
            ),
            ("enums", (none.clone(), true), (vec!["gen/enums.ts"], true)),
        ] {
            for (config, want) in [
                (ModuleConfig::default(), rules),
                (config.clone(), with_config),
            ] {
                let (found, named) =
                    resolve_import("apps/web/x.ts", spec, &files, &manifests, &config);
                let found: Vec<&str> = found.into_iter().map(RelativePath::as_str).collect();
                assert_eq!((found, named), want, "{spec} {config:?}");
            }
        }
    }

    /// Node subpath imports through the manifests at or above the importer
    /// (ADR-101 D1): mapped, unmapped, and under an unreadable manifest.
    #[test]
    fn resolve_subpath_imports_table() {
        let files: Vec<RelativePath> = ["src/real.ts", "other/a.ts", "lib/b/c.ts"]
            .iter()
            .map(|p| path(p))
            .collect();
        let mut root = manifest("", "r", &[], &[]);
        root.imports = vec![
            (String::from("#int/a"), String::from("./src/real.ts")),
            (String::from("#lib/*"), String::from("./lib/*.ts")),
        ];
        let mut elsewhere = manifest("other", "o", &[], &[]);
        elsewhere.imports = vec![(String::from("#int/b"), String::from("./a.ts"))];
        let unreadable = Manifest {
            folder: String::from("deep"),
            ..Manifest::default()
        };
        let none: Vec<&str> = Vec::new();
        for (importer, spec, manifests, want) in [
            (
                "x.ts",
                "#int/a",
                vec![root.clone()],
                (vec!["src/real.ts"], true),
            ),
            (
                "x.ts",
                "#lib/b/c",
                vec![root.clone()],
                (vec!["lib/b/c.ts"], true),
            ),
            (
                "x.ts",
                "#int/b",
                vec![root.clone(), elsewhere.clone()],
                (none.clone(), false),
            ),
            (
                "other/x.ts",
                "#int/b",
                vec![root.clone(), elsewhere.clone()],
                (vec!["other/a.ts"], true),
            ),
            (
                "deep/x.ts",
                "#int/a",
                vec![root.clone(), unreadable.clone()],
                (vec!["src/real.ts"], false),
            ),
            (
                "x.ts",
                "#int/a",
                vec![root.clone(), unreadable.clone()],
                (vec!["src/real.ts"], true),
            ),
        ] {
            let (found, named) =
                resolve_import(importer, spec, &files, &manifests, &ModuleConfig::default());
            let found: Vec<&str> = found.into_iter().map(RelativePath::as_str).collect();
            assert_eq!((found, named), want, "{importer} {spec}");
        }
    }

    /// An added file at one target of a `paths` entry shadows the base
    /// files at the others with the same capture, in either order, and
    /// what the key otherwise loads: a `baseUrl` and a workspace package
    /// (ADR-101 D1).
    #[test]
    fn shadowed_through_paths_table() {
        let base: Vec<RelativePath> = [
            "gen/x.ts",
            "src/y.ts",
            "packages/utils/index.ts",
            "apps/web/@p/utils.ts",
            "lib/q.ts",
            "one/e.ts",
            "two/e*.ts",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let manifests = [manifest(
            "packages/utils",
            "@p/utils",
            &[("", "./index.ts")],
            &[],
        )];
        let config = module_config(
            &[
                ("~/*", &["src/*", "gen/*"]),
                ("@p/utils", &["packages/constants/index.ts"]),
                ("@e*", &["one/e*", "two/e*"]),
            ],
            &["apps/web"],
        );
        for (added, want) in [
            ("src/x.ts", vec!["gen/x.ts"]),
            ("gen/y.ts", vec!["src/y.ts"]),
            ("src/z.ts", vec![]),
            // The empty capture of `@e*`, both spellings each way.
            ("one/e.ts", vec!["two/e*.ts"]),
            ("two/e*.ts", vec!["one/e.ts"]),
            (
                "packages/constants/index.ts",
                vec!["apps/web/@p/utils.ts", "packages/utils/index.ts"],
            ),
            ("lib/w.ts", vec![]),
        ] {
            let got: Vec<&str> = shadowed(added, &base, &manifests, &config)
                .into_iter()
                .map(RelativePath::as_str)
                .collect();
            assert_eq!(got, want, "{added}");
        }
    }

    /// The unscoped twin of `takes_a_package_name`: an added script or link
    /// at, at a candidate name of or beneath `<baseUrl>/<name>`, and a link
    /// above it; not without a `baseUrl`, not for a scoped name, not for a
    /// removal or a modification.
    #[test]
    fn takes_a_bare_package_name_table() {
        let manifests = [
            manifest("packages/kit", "kit", &[], &[]),
            manifest("packages/s", "@s/kit", &[], &[]),
        ];
        let under = module_config(&[], &["apps/web"]);
        let file = |p: &str| changed(p, None, entry(EntryKind::File, b"x;\n"));
        let link = |p: &str| changed(p, None, entry(EntryKind::Symlink, b"../x"));
        for (change, config, want) in [
            (file("apps/web/kit.ts"), &under, true),
            (file("apps/web/kit/index.tsx"), &under, true),
            (file("apps/web/kit.d.ts"), &under, true),
            (link("apps/web/kit"), &under, true),
            (link("apps/web"), &under, true),
            (file("apps/web/kit.json"), &under, false),
            (file("apps/web/kits.ts"), &under, false),
            (file("apps/web/@s/kit.ts"), &under, false),
            (file("apps/web/kit.ts"), &ModuleConfig::default(), false),
            (modified("apps/web/kit.ts", b"x;\n"), &under, false),
            (
                changed("apps/web/kit.ts", entry(EntryKind::File, b"x;\n"), None),
                &under,
                false,
            ),
        ] {
            let p = change.path.clone();
            assert_eq!(
                takes_a_bare_package_name(&[change], config, &manifests),
                want,
                "{p}"
            );
        }
    }

    /// The configuration is read only for a fix that drops a specifier or
    /// adds a script or a link (ADR-101 D1); in the gates every fix adds
    /// its reproduction test, so every gated fix reads it.
    #[test]
    fn config_read_only_for_a_drop_or_an_add() {
        let file = |p: &str| changed(p, None, entry(EntryKind::File, b"x;\n"));
        for (changes, drops, adds) in [
            (vec![modified("lib/a.ts", b"x;\n")], false, false),
            (vec![file("data/a.json")], false, false),
            (vec![file("lib/a.ts")], false, true),
            (
                vec![changed("lib/l", None, entry(EntryKind::Symlink, b"x"))],
                false,
                true,
            ),
            (
                vec![changed(
                    "lib/a.ts",
                    entry(EntryKind::File, b"import './b';\n"),
                    entry(EntryKind::File, b"x;\n"),
                )],
                true,
                false,
            ),
        ] {
            assert_eq!(
                (drops_a_specifier(&changes), adds_a_script(&changes)),
                (drops, adds),
                "{:?}",
                changes[0].path
            );
        }
        // A gap counts only then: as `Dropped::unnamed`.
        let gap = ModuleConfig {
            gap: Some(ConfigGap::RootDirs),
            ..ModuleConfig::default()
        };
        let files = vec![path("lib/a.ts")];
        let quiet = [modified("lib/a.ts", b"x;\n")];
        assert!(!super::dropped_targets(&quiet, &files, &files, &[], &gap).unnamed);
        let add = [file("lib/b.ts")];
        assert!(super::dropped_targets(&add, &files, &files, &[], &gap).unnamed);
    }

    /// A scoped gap (#347 STOP 2): `in_gap_scope` is "at or beneath", by
    /// whole components, the empty scope the whole tree; a fix is
    /// `unnamed` for a drop in a file there, an added script or link
    /// there or a dropped target there, never for an edit there that
    /// drops nothing, an added non-script there, or a drop elsewhere.
    #[test]
    fn scoped_gap_table() {
        let scoped = |scopes: &[&str]| ModuleConfig {
            gap_scopes: scopes.iter().map(|s| String::from(*s)).collect(),
            ..ModuleConfig::default()
        };
        let app = scoped(&["app", "shared/x.ts"]);
        for (p, want) in [
            ("app", true),
            ("app/a.ts", true),
            ("app/deep/a.ts", true),
            ("apps/a.ts", false),
            ("ap", false),
            ("shared/x.ts", true),
            ("shared/x.tsx", false),
            ("shared/y.ts", false),
            ("lib/app/a.ts", false),
        ] {
            assert_eq!(app.in_gap_scope(p), want, "{p}");
        }
        assert!(scoped(&[""]).in_gap_scope("any/where.ts"));
        assert!(!ModuleConfig::default().in_gap_scope("a.ts"));

        let file = |p: &str| changed(p, None, entry(EntryKind::File, b"x;\n"));
        let drop = |p: &str, spec: &str| {
            changed(
                p,
                entry(EntryKind::File, format!("import '{spec}';\n").as_bytes()),
                entry(EntryKind::File, b"x;\n"),
            )
        };
        let files = vec![
            path("app/a.ts"),
            path("app/x.ts"),
            path("lib/a.ts"),
            path("lib/x.ts"),
            path("lib/y.ts"),
        ];
        let link = changed("app/l", None, entry(EntryKind::Symlink, b"x"));
        for (changes, want) in [
            (vec![drop("app/x.ts", "./a")], true),
            (vec![drop("app/x.ts", "../lib/a")], true),
            (vec![file("app/new.ts")], true),
            (vec![link], true),
            (vec![drop("lib/y.ts", "../app/a")], true),
            (vec![drop("lib/x.ts", "./a")], false),
            (vec![drop("lib/x.ts", "./a"), file("app/data.json")], false),
            (
                vec![
                    drop("lib/x.ts", "./a"),
                    modified("app/x.ts", b"import './a';\nx;\n"),
                ],
                false,
            ),
        ] {
            let got = super::dropped_targets(&changes, &files, &files, &[], &app);
            assert_eq!(got.unnamed, want, "{:?}", changes[0].path);
        }
    }

    /// The `allowJs` walk (ADR-101 D3): a conduit's TypeScript imports join
    /// the targets, JavaScript ones are walked, each file read once, a
    /// changed or removed result is no target, an unnamed specifier or an
    /// unreadable conduit is `Unplantable`, and every read counts.
    #[test]
    fn conduit_walk_table() {
        let tree: Vec<RelativePath> = [
            "lib/x.js", "lib/w.js", "lib/y.ts", "lib/z.ts", "lib/c.ts", "lib/v.js",
        ]
        .iter()
        .map(|p| path(p))
        .collect();
        let bytes = |p: &str| -> Option<Vec<u8>> {
            Some(match p {
                "lib/x.js" => {
                    b"import './w';\nimport './y';\nimport './c';\nimport 'react';\n".to_vec()
                }
                "lib/w.js" => b"import './x';\nimport './z';\n".to_vec(),
                "lib/v.js" => vec![0xff, 0xfe],
                _ => b"export const n = 1;\n".to_vec(),
            })
        };
        let take = |p: &RelativePath, content: &[u8]| {
            unchanged_place(
                p,
                content,
                &BOTH,
                Family::TypeScript,
                &path("t.test.ts"),
                &[],
            )
        };
        let covered = |p: &RelativePath| covers(p, &BOTH, Family::TypeScript);
        // `lib/c.ts` is changed by the fix: a place already.
        let changes = [modified("lib/c.ts", b"x;\n")];
        let config = ModuleConfig::default();
        let walk = Conduits {
            changes: &changes,
            base_files: &tree,
            fix_files: &tree,
            manifests: &[],
            config: &config,
        };
        let mut log: Vec<String> = Vec::new();
        let read = |p: &RelativePath| -> Result<Option<Vec<u8>>, ()> {
            log.push(String::from(p.as_str()));
            Ok(bytes(p.as_str()))
        };
        let (pods, reads) =
            dropped_pods(&[path("lib/x.js")], 4, 10, read, take, covered, Some(walk))
                .expect("no error");
        let DroppedPods::Fit(got, walked) = pods else {
            panic!("fits: {pods:?}")
        };
        assert_eq!(
            got.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(),
            ["lib/x.js", "lib/y.ts", "lib/z.ts"]
        );
        assert_eq!(log, ["lib/x.js", "lib/w.js", "lib/y.ts", "lib/z.ts"]);
        assert_eq!(reads, 4);
        // The conduits come back with the bytes read, in read order
        // (review run 1 of PR #367, finding 6).
        assert_eq!(
            walked,
            [
                (path("lib/x.js"), bytes("lib/x.js").expect("bytes")),
                (path("lib/w.js"), bytes("lib/w.js").expect("bytes")),
            ]
        );
        // Every read counts: three leave `lib/z.ts` none.
        let read = |p: &RelativePath| -> Result<Option<Vec<u8>>, ()> { Ok(bytes(p.as_str())) };
        assert_eq!(
            dropped_pods(&[path("lib/x.js")], 4, 3, read, take, covered, Some(walk))
                .expect("no error"),
            (DroppedPods::Over, 3)
        );
        assert_eq!(
            dropped_pods(&[path("lib/x.js")], 4, 1, read, take, covered, Some(walk))
                .expect("no error"),
            (DroppedPods::Over, 1)
        );
        // Over the free slots.
        assert_eq!(
            dropped_pods(&[path("lib/x.js")], 2, 10, read, take, covered, Some(walk))
                .expect("no error")
                .0,
            DroppedPods::Over
        );
        // A removed result is no target either: not in the fix's tree.
        let fewer: Vec<RelativePath> = tree
            .iter()
            .filter(|p| p.as_str() != "lib/z.ts")
            .cloned()
            .collect();
        let gone = Conduits {
            fix_files: &fewer,
            ..walk
        };
        let DroppedPods::Fit(got, _) =
            dropped_pods(&[path("lib/x.js")], 4, 10, read, take, covered, Some(gone))
                .expect("no error")
                .0
        else {
            panic!("fits")
        };
        assert_eq!(
            got.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(),
            ["lib/x.js", "lib/y.ts"]
        );
        // Not UTF-8, and no content: unplantable.
        for conduit in ["lib/v.js", "lib/none.js"] {
            let read = |p: &RelativePath| -> Result<Option<Vec<u8>>, ()> {
                Ok((p.as_str() != "lib/none.js")
                    .then(|| bytes(p.as_str()))
                    .flatten())
            };
            assert_eq!(
                dropped_pods(&[path(conduit)], 4, 10, read, take, covered, Some(walk))
                    .expect("no error")
                    .0,
                DroppedPods::Unplantable,
                "{conduit}"
            );
        }
        // An own-looking specifier that names no file.
        let read = |p: &RelativePath| -> Result<Option<Vec<u8>>, ()> {
            Ok(Some(if p.as_str() == "lib/x.js" {
                b"import './gone';\n".to_vec()
            } else {
                b"x;\n".to_vec()
            }))
        };
        assert_eq!(
            dropped_pods(&[path("lib/x.js")], 4, 10, read, take, covered, Some(walk))
                .expect("no error")
                .0,
            DroppedPods::Unplantable
        );
        // Without the walk: `lib/x.js` alone.
        let DroppedPods::Fit(got, walked) =
            dropped_pods(&[path("lib/x.js")], 4, 10, read, take, covered, None)
                .expect("no error")
                .0
        else {
            panic!("fits")
        };
        assert_eq!(got.len(), 1);
        assert!(walked.is_empty());
    }

    /// The charge of a lockfile (#382, ADR-107 D5): one read per
    /// `LOCKFILE_BYTES_PER_READ` bytes or part of them, at least one, and
    /// the bound costs at most 36 reads while one MiB more would not.
    #[test]
    fn lockfile_charge_table() {
        for (bytes, charge) in [
            (0, 1),
            (1, 1),
            (LOCKFILE_BYTES_PER_READ, 1),
            (LOCKFILE_BYTES_PER_READ + 1, 2),
            (354_529, 2),
            (1_498_966, 8),
            (1_762_893, 10),
            (MAX_LOCKFILE_BYTES, 33),
            (usize::MAX, usize::MAX.div_ceil(LOCKFILE_BYTES_PER_READ)),
        ] {
            assert_eq!(lockfile_charge(bytes), charge, "{bytes}");
        }
        assert!(lockfile_charge(MAX_LOCKFILE_BYTES) <= MAX_IMPORTER_READS / 100);
        assert!(lockfile_charge(MAX_LOCKFILE_BYTES + (1 << 20)) > MAX_IMPORTER_READS / 100);
        assert_eq!(MAX_LOCKFILE_BYTES % (1 << 20), 0);
    }
}
