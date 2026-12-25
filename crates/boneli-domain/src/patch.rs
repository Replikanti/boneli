//! The patch policy: the rules a fix diff must pass before it is verified
//! (`docs/ARCHITECTURE.md`, "Debugging line", "Patch policy"; ADR-013).
//!
//! [`patch_policy`] is a pure function over a [`Patch`], the changed paths
//! with their full before and after entries and the base tree's symlinks.
//! The domain computes everything itself: the line edit distance, the path
//! classes, the symlink walks, the JS/TS and Python test markers and the
//! suppression directives, so the verdict never rests on a number an
//! adapter computed, and the replay gate covers it (`patch_corpus`). It is
//! deterministic and fails closed: what the policy cannot judge (a gitlink,
//! a binary, a link through a link, a test file it cannot read) is refused.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use crate::gate::{CitationProblem, path_problem};
use crate::line_diff::{Cost, Over, cost, line_count};
use crate::patch_directive::{self, Directive};
use crate::patch_js::{
    Marker, after_declarations, base_declarations, base_marker_counts, has_test_key, marker_counts,
};
use crate::patch_path::{
    ForbiddenClass, alias_key, forbidden_class, forbidden_link_class, is_component_file, is_js_ts,
    is_py, is_py_test_config, is_py_test_file, is_test_config, is_test_file, is_test_path,
};
use crate::patch_py::{
    PyMarker, base_py_declarations, base_py_marker_counts, foreign_encoding, has_pytest_section,
    py_declarations, py_marker_counts,
};

/// What a git tree entry is: git's modes 100644, 100755, 120000 and 160000
/// (ADR-013, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// An executable regular file.
    Executable,
    /// A symlink; the data is its target.
    Symlink,
    /// A submodule commit; the data is the commit id in hex.
    Gitlink,
}

/// One side of a changed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The kind.
    pub kind: EntryKind,
    /// The content, the link target or the gitlink's commit id.
    pub data: Vec<u8>,
}

/// One changed path: `None` on a side where the path is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Repository-relative path (the citation path rule, ADR-002 D2).
    pub path: String,
    /// The entry in the base tree.
    pub before: Option<Entry>,
    /// The entry after the fix.
    pub after: Option<Entry>,
}

/// A symlink of the base tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseLink {
    /// Repository-relative path.
    pub path: String,
    /// The target.
    pub target: Vec<u8>,
}

/// A fix diff as the policy sees it: the changes in strictly ascending byte
/// order of their paths, and every symlink of the base tree in the same
/// order (ADR-013, D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    /// The changed paths.
    pub changes: Vec<Change>,
    /// The base tree's symlinks.
    pub base_links: Vec<BaseLink>,
}

/// Why two trees have no [`Patch`] the policy can read: a path the patch
/// would carry is not UTF-8, so it has no text form (ADR-018, D5;
/// ADR-023, D6). The first such path is reported, changes before base
/// links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadablePath {
    /// A changed path is not UTF-8.
    Change {
        /// The index the change would have in [`Patch::changes`].
        index: usize,
    },
    /// The path of a symlink of the base is not UTF-8.
    BaseLink {
        /// The index the link would have in [`Patch::base_links`].
        index: usize,
    },
}

/// The size limits, inclusive (ADR-013, D3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchLimits {
    /// At most this many changed paths.
    pub max_changed_files: NonZeroU32,
    /// At most this many inserted plus deleted lines.
    pub max_changed_lines: NonZeroU32,
    /// At most this many bytes in those lines.
    pub max_changed_bytes: NonZeroU32,
}

impl PatchLimits {
    /// 25 files, 1,000 lines and 42,000 bytes: the 97th percentile of
    /// human bug fixes in the first stack's repositories, rounded up
    /// (ADR-013, D3 and D8).
    pub const DEFAULT: PatchLimits = PatchLimits {
        max_changed_files: NonZeroU32::MIN.saturating_add(24),
        max_changed_lines: NonZeroU32::MIN.saturating_add(999),
        max_changed_bytes: NonZeroU32::MIN.saturating_add(41_999),
    };
}

/// The most `BaseLinkMalformed` violations a verdict names (ADR-013, D2
/// step 3); [`PatchViolation::BaseLinksLeftOut`] counts the rest, and the
/// base check of the verifier names as many. Their number is the base's
/// (up to three per link), so a list left whole could make the verdict's
/// line of the run log too long to append: with a one-file fix, 10,921
/// base links whose names hold a backslash already do (#408). One
/// violation is at most 6 values in the run log's encoding of a
/// violation, so 32 are at most 192 of its 65,536 values per line, and
/// such links have one cause the operator removes (a checkout with names
/// the workspace cannot carry), which the first 32 show. A smaller number
/// hides that cause no better; a larger one buys nothing the operator
/// acts on and moves the line closer to the store's bound.
pub const MAX_NAMED_VIOLATIONS: usize = 32;

/// Why a change or a base link is malformed (ADR-013, D2 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeProblem {
    /// The path is not strictly greater than the previous one in byte
    /// order (a duplicate included).
    OutOfOrder,
    /// The path breaks the citation path rule.
    Path(CitationProblem),
    /// The before and after sides are equal.
    NoChange,
    /// A symlink side has an empty target.
    EmptyLinkTarget,
    /// A symlink side has NUL in its target.
    NulInLinkTarget,
    /// The before side and the base links disagree: a `before` symlink
    /// without an equal base link, or a base link whose change's `before`
    /// is not that symlink.
    BaseLinkMismatch,
}

/// Why a file's after side is not text (ADR-013, D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotText {
    /// NUL anywhere in the content.
    Nul,
    /// Not valid UTF-8.
    NotUtf8,
    /// An explicit bidi formatting character (Trojan Source).
    BidiControl,
}

/// Why a symlink, or an entry beneath one, is refused (ADR-013, D6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkProblem {
    /// The target is not UTF-8.
    NotUtf8,
    /// The target is longer than 4,095 bytes.
    TooLong,
    /// The target starts with `/`.
    Absolute,
    /// The target holds `\` or `:`, or a component of dots and spaces that
    /// Windows trims to `.` or `..`.
    WindowsForm,
    /// The walk pops past the repository root.
    Escapes,
    /// The walk, or the entry's own path, passes through a symlink of the
    /// tree after the fix.
    ThroughLink,
    /// The target resolves into a forbidden path.
    Into(ForbiddenClass),
    /// The target resolves to the root, which holds `.git`, or to a
    /// directory above a forbidden path the patch or its links name.
    Encloses(ForbiddenClass),
}

/// Why a change disables tests (ADR-013, D7; ADR-124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TestDisabling {
    /// More occurrences of the marker after the change than before.
    Marker(Marker),
    /// The same for a marker of Python's test tools (ADR-124, D1).
    PyMarker(PyMarker),
    /// A test file is deleted or stops being a regular file.
    DeletedTestFile,
    /// A test file has fewer active test declarations.
    TestsRemoved,
    /// A test runner's configuration changes.
    TestConfigChanged,
    /// The file may hold tests the policy cannot read: a Python file in
    /// another encoding, or a `.vue` or `.svelte` file with in-source tests
    /// (ADR-124, D3 and D6).
    UnreadableTests,
}

/// One reason the policy refuses a patch. Indices count changes or base
/// links from 0; a violation never carries content (ADR-013, D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchViolation {
    /// More changed paths than the limit; nothing else is judged.
    TooManyFiles {
        /// The number of changes.
        files: usize,
        /// The limit.
        limit: u32,
    },
    /// No changes: an empty fix is not a fix.
    Empty,
    /// A change is malformed; the patch is not judged further.
    Malformed {
        /// The change.
        index: usize,
        /// What is wrong with it.
        problem: ChangeProblem,
    },
    /// A base link is malformed; the patch is not judged further.
    BaseLinkMalformed {
        /// The base link.
        index: usize,
        /// What is wrong with it.
        problem: ChangeProblem,
    },
    /// The base links have more than [`MAX_NAMED_VIOLATIONS`] problems:
    /// the verdict names the first of them as `BaseLinkMalformed` and
    /// counts the rest here. Always the last violation of its verdict,
    /// right after those, and never with a count of 0.
    BaseLinksLeftOut {
        /// How many `BaseLinkMalformed` were left out.
        count: usize,
    },
    /// More changed lines than the limit.
    TooManyLines {
        /// The limit.
        limit: u32,
    },
    /// More bytes in the changed lines than the limit.
    TooManyBytes {
        /// The limit.
        limit: u32,
    },
    /// The change touches a forbidden path, or a path a link at a
    /// forbidden path reaches.
    Forbidden {
        /// The change.
        index: usize,
        /// The first matching class.
        class: ForbiddenClass,
    },
    /// The change has a gitlink side, whose content the policy cannot see.
    Gitlink {
        /// The change.
        index: usize,
    },
    /// The after side is a file that is not text.
    NotText {
        /// The change.
        index: usize,
        /// The first reason.
        reason: NotText,
    },
    /// The after side is a symlink that is refused, or lies beneath one.
    Link {
        /// The change.
        index: usize,
        /// The first problem.
        problem: LinkProblem,
    },
    /// The change disables tests.
    DisablesTests {
        /// The change.
        index: usize,
        /// How.
        reason: TestDisabling,
    },
    /// The change adds a suppression directive, moves one onto other
    /// code, or removes an ending one (ADR-081), or widens a base range or
    /// makes a base directive live or inert (ADR-083).
    SuppressesChecks {
        /// The change.
        index: usize,
        /// Which kind.
        directive: Directive,
    },
}

/// The policy's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchVerdict {
    /// The patch passes, with its size.
    Pass {
        /// Changed paths.
        files: u32,
        /// Inserted plus deleted lines.
        lines: u32,
    },
    /// The patch is refused, every violation in order (ADR-013, D2).
    Reject(Vec<PatchViolation>),
}

/// Judges a patch (ADR-013, D2).
///
/// 1. More changes than the file limit: `TooManyFiles`, nothing else runs.
///    This bounds every later step by the file limit.
/// 2. No changes: `Empty`.
/// 3. Validation of the changes, then of the base links; every problem of
///    the changes is reported, and of the base links the first
///    [`MAX_NAMED_VIOLATIONS`], then `BaseLinksLeftOut` with the number
///    left out when there are more (#408); nothing else runs, so an
///    inconsistent patch is never judged.
/// 4. Size: `TooManyLines` or `TooManyBytes`, whichever budget the count
///    crosses first, first in the list.
/// 5. Per change, in index order, each family once: `Forbidden`,
///    `Gitlink`, `NotText`, `Link`, then `DisablesTests` for each marker
///    in [`Marker`] order or, when there is none, in [`PyMarker`] order,
///    `DeletedTestFile`, `TestsRemoved`, `TestConfigChanged` and
///    `UnreadableTests` (which stands in for markers and `TestsRemoved`;
///    ADR-124), then `SuppressesChecks` for each refused directive in
///    [`Directive`] order (ADR-081).
/// 6. No violation: `Pass`.
///
/// No input panics: arithmetic is checked or saturating, and indexing goes
/// through `get`.
pub fn patch_policy(patch: &Patch, limits: &PatchLimits) -> PatchVerdict {
    let files = patch.changes.len();
    let file_limit = limits.max_changed_files.get();
    let within = u32::try_from(files)
        .ok()
        .filter(|count| *count <= file_limit);
    let Some(file_count) = within else {
        return PatchVerdict::Reject(vec![PatchViolation::TooManyFiles {
            files,
            limit: file_limit,
        }]);
    };
    if patch.changes.is_empty() {
        return PatchVerdict::Reject(vec![PatchViolation::Empty]);
    }
    let malformed = validate(patch);
    if !malformed.is_empty() {
        return PatchVerdict::Reject(malformed);
    }
    let mut violations = Vec::new();
    let line_limit = limits.max_changed_lines.get();
    let byte_limit = limits.max_changed_bytes.get();
    let lines = match changed_size(&patch.changes, line_limit, byte_limit) {
        Ok(lines) => Some(lines),
        Err(Over::Lines) => {
            violations.push(PatchViolation::TooManyLines { limit: line_limit });
            None
        }
        Err(Over::Bytes) => {
            violations.push(PatchViolation::TooManyBytes { limit: byte_limit });
            None
        }
    };
    let context = Context::new(patch);
    for (index, change) in patch.changes.iter().enumerate() {
        judge_change(index, change, &context, &mut violations);
    }
    match lines {
        Some(lines) if violations.is_empty() => PatchVerdict::Pass {
            files: file_count,
            lines,
        },
        _ => PatchVerdict::Reject(violations),
    }
}

fn is_link(entry: Option<&Entry>) -> bool {
    entry.is_some_and(|e| e.kind == EntryKind::Symlink)
}

fn is_regular(entry: Option<&Entry>) -> bool {
    entry.is_some_and(|e| matches!(e.kind, EntryKind::File | EntryKind::Executable))
}

/// The problems of a symlink target that make a tree inconsistent
/// (ADR-010, D2): empty, or NUL in it.
fn target_problems(target: &[u8]) -> impl Iterator<Item = ChangeProblem> {
    [
        target.is_empty().then_some(ChangeProblem::EmptyLinkTarget),
        target
            .contains(&0)
            .then_some(ChangeProblem::NulInLinkTarget),
    ]
    .into_iter()
    .flatten()
}

/// The problems of one path in a sorted list: out of order, then the path
/// rule.
fn path_problems(path: &str, previous: Option<&str>) -> impl Iterator<Item = ChangeProblem> {
    [
        previous
            .is_some_and(|p| path <= p)
            .then_some(ChangeProblem::OutOfOrder),
        path_problem(path).map(ChangeProblem::Path),
    ]
    .into_iter()
    .flatten()
}

/// The base-link half of step 3 of [`patch_policy`]: a
/// `BaseLinkMalformed` for every problem of every base link, in index
/// order (out of order, the path rule, an empty target, NUL in the
/// target). It reads only the base links, whatever the changes, and the
/// policy refuses every patch that has one, so a base for which it is not
/// empty admits no fix (ADR-013, D2; ADR-018, D5). One per problem, so its
/// length is the base's: up to three per link. The policy's verdict names
/// the first [`MAX_NAMED_VIOLATIONS`] of them and counts the rest.
pub fn base_link_violations(base_links: &[BaseLink]) -> Vec<PatchViolation> {
    let mut base_problems = Vec::new();
    let mut previous: Option<&str> = None;
    for (index, link) in base_links.iter().enumerate() {
        let problems = path_problems(&link.path, previous).chain(target_problems(&link.target));
        base_problems
            .extend(problems.map(|problem| PatchViolation::BaseLinkMalformed { index, problem }));
        previous = Some(&link.path);
    }
    base_problems
}

/// What a protected base link protects on every path once the policy gave
/// up its resolution (step 4, ADR-013 D6): every change of every patch on
/// the base is refused for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedEverywhere {
    /// A forbidden class: every change is `Forbidden` (with the lowest
    /// class that protects it).
    Class(ForbiddenClass),
    /// Test configuration: every change is
    /// `DisablesTests(TestConfigChanged)`.
    TestConfig,
}

/// The patch policy's whole judgement of a base's links alone, what
/// [`base_link_refusals`] gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseLinkRefusals {
    /// Step 3: [`base_link_violations`], whole and in the policy's order.
    /// When it is not empty the policy refuses every patch with the first
    /// [`MAX_NAMED_VIOLATIONS`] of these and a count of the rest, and step
    /// 4 never runs, so `everywhere` is then empty.
    pub malformed: Vec<PatchViolation>,
    /// Step 4: the guards whose resolution of an unchanged base link at a
    /// protected path gave up (a target not UTF-8 or over [`MAX_TARGET`],
    /// more than `MAX_STATES` states, the patch's `MAX_STEPS` spent), in
    /// class order, then test configuration. A guard of test files alone
    /// is left out: it refuses only changes it finds disabling tests, not
    /// every change.
    pub everywhere: Vec<ProtectedEverywhere>,
}

impl BaseLinkRefusals {
    /// Whether the base's links alone refuse no patch.
    pub fn is_empty(&self) -> bool {
        self.malformed.is_empty() && self.everywhere.is_empty()
    }
}

/// The patch policy's judgement of a base's links alone: everything in it
/// that refuses every patch on the base, whatever the changes (#338).
/// Step 3's half is [`base_link_violations`], which the policy's
/// validation calls; step 4's is the policy's own `Context` built for the
/// base with no change, read for the guards it protects every path with.
/// A patch that changes no base link and adds no link, such as a one-file
/// fix of a regular file, builds the same link tree, so the policy gives
/// it those guards too: when this is not empty the policy refuses such a
/// patch, and when it is empty the base's links refuse such a patch only
/// at the paths a protected link reaches.
pub fn base_link_refusals(base_links: &[BaseLink]) -> BaseLinkRefusals {
    let malformed = base_link_violations(base_links);
    if !malformed.is_empty() {
        return BaseLinkRefusals {
            malformed,
            everywhere: Vec::new(),
        };
    }
    let base = Patch {
        changes: Vec::new(),
        base_links: base_links.to_vec(),
    };
    let everywhere = guards_of(Context::new(&base).everywhere)
        .filter_map(|guard| match guard {
            Guard::Class(class) => Some(ProtectedEverywhere::Class(class)),
            Guard::TestConfig => Some(ProtectedEverywhere::TestConfig),
            Guard::TestFile | Guard::PyTestFile => None,
        })
        .collect();
    BaseLinkRefusals {
        malformed,
        everywhere,
    }
}

/// Step 3 of [`patch_policy`]: every problem of the changes, then the
/// first [`MAX_NAMED_VIOLATIONS`] of the base links'
/// ([`base_link_violations`]) and one `BaseLinksLeftOut` counting the
/// rest, so the verdict's length is bounded by the file limit whatever
/// the base.
fn validate(patch: &Patch) -> Vec<PatchViolation> {
    let mut base_problems = base_link_violations(&patch.base_links);
    // Matching a change against the base links needs them sorted and
    // well formed; when they are not, they are refused anyway. Judged on
    // the whole list, before the cap below.
    let base_ok = base_problems.is_empty();
    let mut out = Vec::new();
    let mut previous: Option<&str> = None;
    for (index, change) in patch.changes.iter().enumerate() {
        let mut problems: Vec<ChangeProblem> = path_problems(&change.path, previous).collect();
        previous = Some(&change.path);
        if change.before == change.after {
            problems.push(ChangeProblem::NoChange);
        }
        for side in [&change.before, &change.after].into_iter().flatten() {
            if side.kind == EntryKind::Symlink {
                for problem in target_problems(&side.data) {
                    if !problems.contains(&problem) {
                        problems.push(problem);
                    }
                }
            }
        }
        if base_ok && base_link_mismatch(patch, change) {
            problems.push(ChangeProblem::BaseLinkMismatch);
        }
        out.extend(
            problems
                .into_iter()
                .map(|problem| PatchViolation::Malformed { index, problem }),
        );
    }
    let left_out = base_problems.len().saturating_sub(MAX_NAMED_VIOLATIONS);
    base_problems.truncate(MAX_NAMED_VIOLATIONS);
    out.extend(base_problems);
    if left_out > 0 {
        out.push(PatchViolation::BaseLinksLeftOut { count: left_out });
    }
    out
}

/// Whether a change's before side disagrees with the base links: a
/// `before` symlink without an equal base link, or a base link at the
/// path whose change's `before` is not that symlink.
fn base_link_mismatch(patch: &Patch, change: &Change) -> bool {
    let base = patch
        .base_links
        .binary_search_by(|link| link.path.as_str().cmp(change.path.as_str()))
        .ok()
        .and_then(|at| patch.base_links.get(at));
    match (&change.before, base) {
        (Some(before), Some(link)) => {
            before.kind != EntryKind::Symlink || before.data != link.target
        }
        (Some(before), None) => before.kind == EntryKind::Symlink,
        (None, Some(_)) => true,
        (None, None) => false,
    }
}

/// What a side contributes to the size.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    Absent,
    Regular,
    Link,
    Gitlink,
}

/// The text of a regular file: valid UTF-8 without NUL.
fn text(entry: Option<&Entry>) -> Option<&str> {
    let entry = entry.filter(|e| is_regular(Some(e)))?;
    if entry.data.contains(&0) {
        return None;
    }
    core::str::from_utf8(&entry.data).ok()
}

/// What a side contributes (ADR-013, D3): a text file's content, a
/// symlink's target or a gitlink's id (one line), nothing for a binary or
/// an absent side.
fn side(entry: Option<&Entry>) -> (&[u8], Category) {
    match entry {
        None => (&[], Category::Absent),
        Some(e) => match e.kind {
            EntryKind::File | EntryKind::Executable => (
                text(Some(e)).map_or(&[][..], str::as_bytes),
                Category::Regular,
            ),
            EntryKind::Symlink => (e.data.as_slice(), Category::Link),
            EntryKind::Gitlink => (e.data.as_slice(), Category::Gitlink),
        },
    }
}

/// A change's lines and bytes, or the budget it crosses. A type change (a
/// file to a symlink, say) shares no lines, as git shows it as a deletion
/// and an addition.
fn change_cost(change: &Change, max_lines: usize, max_bytes: usize) -> Result<Cost, Over> {
    let (before, from) = side(change.before.as_ref());
    let (after, to) = side(change.after.as_ref());
    if from == to || from == Category::Absent || to == Category::Absent {
        return cost(before, after, max_lines, max_bytes);
    }
    let lines = line_count(before).saturating_add(line_count(after));
    let bytes = before.len().saturating_add(after.len());
    if lines > max_lines {
        Err(Over::Lines)
    } else if bytes > max_bytes {
        Err(Over::Bytes)
    } else {
        Ok(Cost { lines, bytes })
    }
}

/// Step 4 of [`patch_policy`]: the total lines, or the budget the count
/// crosses first. Each change's search is cut off at what is left.
fn changed_size(changes: &[Change], line_limit: u32, byte_limit: u32) -> Result<u32, Over> {
    let max_lines = usize::try_from(line_limit).unwrap_or(usize::MAX);
    let max_bytes = usize::try_from(byte_limit).unwrap_or(usize::MAX);
    let (mut lines, mut bytes) = (0usize, 0usize);
    for change in changes {
        let left_lines = max_lines.checked_sub(lines).ok_or(Over::Lines)?;
        let left_bytes = max_bytes.checked_sub(bytes).ok_or(Over::Bytes)?;
        let cost = change_cost(change, left_lines, left_bytes)?;
        lines = lines.saturating_add(cost.lines);
        bytes = bytes.saturating_add(cost.bytes);
    }
    u32::try_from(lines).map_err(|_| Over::Lines)
}

/// The explicit bidi formatting characters (Trojan Source, CVE-2021-42574).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Why a file's content is not text (ADR-013, D5): NUL anywhere, not
/// UTF-8, or a bidi control. The whole content is read: git's own check
/// reads only the first 8,000 bytes.
fn not_text(data: &[u8]) -> Option<NotText> {
    if data.contains(&0) {
        return Some(NotText::Nul);
    }
    match core::str::from_utf8(data) {
        Err(_) => Some(NotText::NotUtf8),
        Ok(text) => text
            .chars()
            .any(is_bidi_control)
            .then_some(NotText::BidiControl),
    }
}

/// The longest symlink target Linux stores: 4,096 bytes fail with
/// ENAMETOOLONG (ADR-013, D6). Public for the gates' base-link rule
/// (ADR-079, D4).
pub const MAX_TARGET: usize = 4095;

/// The most links one resolution follows, as Linux's ELOOP limit (40).
/// Public for the gates' base-link rule (ADR-079, D4).
pub const MAX_HOPS: usize = 40;

/// The most walk states one protected link's resolution visits before the
/// policy gives up and protects every path (ADR-013, D6).
const MAX_STATES: usize = 256;

/// The alias keys of a path's components ([`alias_key`]).
fn keys(path: &str) -> Vec<String> {
    path.split('/').map(alias_key).collect()
}

/// Whether one key path is a component prefix of the other, or equal.
fn overlaps(a: &[String], b: &[String]) -> bool {
    a.iter().zip(b).all(|(x, y)| x == y)
}

/// The symlinks of the tree after the fix, by alias key: the base links
/// the patch does not change plus the after-side links. A flat trie, so a
/// deep path costs no recursion: node 0 is the root, `children` maps a
/// node and an alias key to the child node, and `targets` holds the
/// targets of the links at a node (several when names alias).
struct LinkTree<'a> {
    children: BTreeMap<(usize, String), usize>,
    targets: Vec<Vec<&'a [u8]>>,
    /// Every link, path and target.
    links: Vec<(&'a str, &'a [u8])>,
}

const ROOT: usize = 0;

impl<'a> LinkTree<'a> {
    fn after(patch: &'a Patch) -> LinkTree<'a> {
        let mut tree = LinkTree {
            children: BTreeMap::new(),
            targets: vec![Vec::new()],
            links: Vec::new(),
        };
        let changed = |path: &str| {
            patch
                .changes
                .binary_search_by(|c| c.path.as_str().cmp(path))
                .is_ok()
        };
        for link in &patch.base_links {
            if !changed(&link.path) {
                tree.insert(&link.path, &link.target);
            }
        }
        for change in &patch.changes {
            if let Some(after) = change.after.as_ref().filter(|e| is_link(Some(e))) {
                tree.insert(&change.path, &after.data);
            }
        }
        tree
    }

    fn insert(&mut self, path: &'a str, target: &'a [u8]) {
        let mut node = ROOT;
        for component in path.split('/') {
            let next = self.targets.len();
            let child = *self
                .children
                .entry((node, alias_key(component)))
                .or_insert(next);
            if child == next {
                self.targets.push(Vec::new());
            }
            node = child;
        }
        if let Some(targets) = self.targets.get_mut(node) {
            targets.push(target);
        }
        self.links.push((path, target));
    }

    /// The child of `node` at `component`; `None` off the trie, where no
    /// link can be.
    fn child(&self, node: Option<usize>, component: &str) -> Option<usize> {
        self.children.get(&(node?, alias_key(component))).copied()
    }

    /// The targets of the links at `node`; empty where there is none.
    fn targets(&self, node: Option<usize>) -> &[&'a [u8]] {
        node.and_then(|n| self.targets.get(n))
            .map_or(&[], Vec::as_slice)
    }
}

/// What a link at a protected path protects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Guard {
    Class(ForbiddenClass),
    TestConfig,
    /// A link at a test file or in a test directory: what it reaches is a
    /// test file (D7).
    TestFile,
    /// The same where that link, or one followed on the way, has a Python
    /// name: what it reaches is read as Python too (ADR-124, D7).
    PyTestFile,
}

/// The readings of a link target, each as its components in order: split
/// at `/`, and when it holds a `\`, also split at both, as a Windows
/// checkout reads it. A reading that is absolute (`/x`, `\\server`) is
/// dropped: nothing in the patch can be there.
fn readings(target: &str) -> Vec<Vec<&str>> {
    let mut out = Vec::new();
    if !target.starts_with('/') {
        out.push(target.split('/').collect());
    }
    if target.contains('\\') && !target.starts_with(['/', '\\']) {
        out.push(target.split(['/', '\\']).collect());
    }
    out
}

/// The work budget of all protected-link resolutions of one patch
/// together, in bytes walked: each component costs its length plus one.
/// It is 256 walks ([`MAX_STATES`]) of one longest target (4,095 bytes,
/// [`MAX_TARGET`]) each, rounded to 2^20. It bounds the time, the places
/// the arena holds and the key bytes they store; past it, every path is
/// protected (ADR-013, D6).
const MAX_STEPS: usize = 1 << 20;

/// One directory a resolution reached, in an arena shared by every
/// resolution of a patch: its parent, its trie node in the link tree, and
/// the guards of the protected paths at it and beneath it.
struct Place {
    parent: usize,
    node: Option<usize>,
    at: u16,
    beneath: u16,
}

/// The first bit after those of the forbidden classes. Every other bit
/// counts from here, so a new class moves them (ADR-130).
const AFTER_CLASSES: u16 = ForbiddenClass::ALL.len() as u16;

/// The guard bits of a [`Guard`]: one per forbidden class, then test
/// configuration, then test file and Python test file.
fn guard_bit(guard: Guard) -> u16 {
    match guard {
        Guard::Class(class) => 1 << (class as u16),
        Guard::TestConfig => 1 << AFTER_CLASSES,
        Guard::TestFile => 1 << (AFTER_CLASSES + 1),
        Guard::PyTestFile => 1 << (AFTER_CLASSES + 2),
    }
}

/// Marks what a link reaches that lies in a directory which another link at
/// a test path reaches. It is no guard, it only carries the search for
/// Python names on (ADR-124, D7). The last bit: past the 16th this constant
/// does not compile.
const BENEATH_TESTS: u16 = 1 << (AFTER_CLASSES + 3);

fn guards_of(bits: u16) -> impl Iterator<Item = Guard> {
    let mut all: Vec<Guard> = ForbiddenClass::ALL.into_iter().map(Guard::Class).collect();
    all.push(Guard::TestConfig);
    all.push(Guard::TestFile);
    all.push(Guard::PyTestFile);
    all.into_iter().filter(move |g| bits & guard_bit(*g) != 0)
}

/// One resolution in progress: its place, its stack of (parts index, next
/// component), innermost last, the links it followed and the guards it
/// marks with, to which a link with a Python name adds one.
type State = (usize, Vec<(usize, usize)>, usize, u16);

/// The paths every protected link reaches, as places in an arena (the
/// root is place 0), so a branch copies a place index instead of a path,
/// and a path is stored once however often it is reached.
struct Reached<'a> {
    places: Vec<Place>,
    children: BTreeMap<(usize, String), usize>,
    /// Target components, one entry per (link node, target, reading)
    /// followed, shared by every branch.
    parts: Vec<Vec<&'a str>>,
    followed: BTreeMap<(usize, usize, usize), usize>,
    /// Work left for the whole patch, in bytes walked ([`MAX_STEPS`]).
    steps: usize,
}

const PLACE_ROOT: usize = 0;

impl<'a> Reached<'a> {
    fn new() -> Reached<'a> {
        Reached {
            places: vec![Place {
                parent: PLACE_ROOT,
                node: Some(ROOT),
                at: 0,
                beneath: 0,
            }],
            children: BTreeMap::new(),
            parts: Vec::new(),
            followed: BTreeMap::new(),
            steps: MAX_STEPS,
        }
    }

    /// The child place of `place` at `component`, made on first use.
    fn child(&mut self, tree: &LinkTree<'a>, place: usize, component: &str) -> usize {
        let key = (place, alias_key(component));
        if let Some(&child) = self.children.get(&key) {
            return child;
        }
        let node = self
            .places
            .get(place)
            .and_then(|p| tree.child(p.node, component));
        let child = self.places.len();
        self.places.push(Place {
            parent: place,
            node,
            at: 0,
            beneath: 0,
        });
        self.children.insert(key, child);
        child
    }

    fn parent(&self, place: usize) -> usize {
        self.places.get(place).map_or(PLACE_ROOT, |p| p.parent)
    }

    /// Marks `place` protected by `bits` and every ancestor as having a
    /// protected path beneath it.
    fn mark(&mut self, place: usize, bits: u16) {
        if let Some(p) = self.places.get_mut(place) {
            p.at |= bits;
        }
        let mut current = place;
        while current != PLACE_ROOT {
            current = self.parent(current);
            match self.places.get_mut(current) {
                Some(p) if p.beneath & bits != bits => p.beneath |= bits,
                _ => break,
            }
        }
    }

    /// The parts index of one reading of one target of the links at a
    /// trie node, stored once.
    fn parts_of(&mut self, key: (usize, usize, usize), reading: Vec<&'a str>) -> usize {
        if let Some(&index) = self.followed.get(&key) {
            return index;
        }
        let index = self.parts.len();
        self.parts.push(reading);
        self.followed.insert(key, index);
        index
    }

    /// Marks every place a reader of the link at `path` with `target` may
    /// land on or pass. At a component that aliases a link, both readings
    /// continue: the link is followed (every target of every aliasing
    /// link, in every reading of [`readings`]) up to [`MAX_HOPS`], and the
    /// name is also walked as the real directory a case-sensitive checkout
    /// may hold. `false` when a resolution needs more than [`MAX_STATES`]
    /// states, meets a target over [`MAX_TARGET`] bytes or that is not
    /// UTF-8, or the patch runs out of [`MAX_STEPS`]; the caller then
    /// protects every path. Outward and absolute targets end a branch:
    /// nothing in the patch can be there.
    fn resolve(&mut self, tree: &LinkTree<'a>, path: &'a str, target: &'a [u8], bits: u16) -> bool {
        if target.len() > MAX_TARGET {
            return false;
        }
        let Ok(target) = core::str::from_utf8(target) else {
            return false;
        };
        let mut start = PLACE_ROOT;
        let mut parents: Vec<&str> = path.split('/').collect();
        parents.pop();
        for component in parents {
            if !self.charge(component) {
                return false;
            }
            start = self.child(tree, start, component);
        }
        // A branch copies at most MAX_HOPS + 1 frames.
        // States are counted when they are made, so at most MAX_STATES
        // wait at any time.
        let mut work: Vec<State> = Vec::new();
        for reading in readings(target) {
            let index = self.parts.len();
            self.parts.push(reading);
            work.push((start, vec![(index, 0)], 0, bits));
        }
        let mut states = work.len();
        while let Some((mut place, mut frames, hops, bits)) = work.pop() {
            let mut outward = false;
            while let Some(&(index, next)) = frames.last() {
                let Some(component) = self.parts.get(index).and_then(|p| p.get(next)).copied()
                else {
                    frames.pop();
                    continue;
                };
                if let Some(top) = frames.last_mut() {
                    top.1 += 1;
                }
                if !self.charge(component) {
                    return false;
                }
                match component {
                    "" | "." => continue,
                    ".." => {
                        if place == PLACE_ROOT {
                            outward = true;
                            break;
                        }
                        place = self.parent(place);
                        continue;
                    }
                    _ => {}
                }
                place = self.child(tree, place, component);
                let node = self.places.get(place).and_then(|p| p.node);
                let targets = tree.targets(node);
                if targets.is_empty() {
                    continue;
                }
                self.mark(place, bits);
                let test = bits & (guard_bit(Guard::TestFile) | BENEATH_TESTS) != 0;
                let followed = if test && is_py(component) {
                    bits | guard_bit(Guard::PyTestFile)
                } else {
                    bits
                };
                if hops >= MAX_HOPS {
                    continue;
                }
                for (t, next_target) in targets.iter().enumerate() {
                    if next_target.len() > MAX_TARGET {
                        return false;
                    }
                    let Ok(text) = core::str::from_utf8(next_target) else {
                        return false;
                    };
                    for (r, reading) in readings(text).into_iter().enumerate() {
                        states += 1;
                        if states > MAX_STATES {
                            return false;
                        }
                        let key = (node.unwrap_or(ROOT), t, r);
                        let index = self.parts_of(key, reading);
                        let mut branch = frames.clone();
                        branch.push((index, 0));
                        work.push((self.parent(place), branch, hops + 1, followed));
                    }
                }
                // The directory reading goes on in this state.
            }
            if !outward {
                self.mark(place, bits);
            }
        }
        true
    }

    /// Follows the links that lie in what a link at a test path reaches:
    /// Python finds a test through `tests/s -> ../s` and `s/base.py ->
    /// c.txt` as through one link (ADR-124, D7). Only the Python guard
    /// comes of it; what these links reach is no JS/TS test file, as
    /// before. `false` as for [`resolve`](Reached::resolve), whose budget
    /// it shares.
    fn resolve_beneath_tests(&mut self, tree: &LinkTree<'a>) -> bool {
        let mut waiting: Vec<(&'a str, &'a [u8])> = tree
            .links
            .iter()
            .copied()
            .filter(|(path, _)| !is_test_path(path))
            .collect();
        loop {
            let before = waiting.len();
            let mut left = Vec::new();
            for (path, target) in waiting {
                match self.lies_beneath_tests(path) {
                    None => return false,
                    Some(false) => left.push((path, target)),
                    Some(true) => {
                        let mut bits = BENEATH_TESTS;
                        if is_py(path) {
                            bits |= guard_bit(Guard::PyTestFile);
                        }
                        if !self.resolve(tree, path, target, bits) {
                            return false;
                        }
                    }
                }
            }
            if left.len() == before {
                return true;
            }
            waiting = left;
        }
    }

    /// Whether a link at a test path reaches `path` or a directory above
    /// it. `None` when the budget is spent.
    fn lies_beneath_tests(&mut self, path: &str) -> Option<bool> {
        let mut place = PLACE_ROOT;
        for component in path.split('/') {
            if !self.charge(component) {
                return None;
            }
            match self.children.get(&(place, alias_key(component))) {
                Some(&child) => place = child,
                None => return Some(false),
            }
            let at = self.places.get(place).map_or(0, |p| p.at);
            if at & (guard_bit(Guard::TestFile) | BENEATH_TESTS) != 0 {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Takes one component's cost from the budget: its length plus one.
    fn charge(&mut self, component: &str) -> bool {
        match self.steps.checked_sub(component.len() + 1) {
            Some(left) => {
                self.steps = left;
                true
            }
            None => false,
        }
    }

    /// The guard bits that protect a change at `path`: a protected place
    /// at or above it, or beneath it.
    fn bits_for(&self, path: &str) -> u16 {
        let mut place = PLACE_ROOT;
        let mut bits = 0u16;
        for component in path.split('/') {
            match self.children.get(&(place, alias_key(component))) {
                Some(&child) => place = child,
                None => return bits,
            }
            bits |= self.places.get(place).map_or(0, |p| p.at);
        }
        bits | self.places.get(place).map_or(0, |p| p.beneath)
    }
}

/// What the whole patch tells about paths, built once: the link tree, the
/// paths links at protected paths reach, and the forbidden paths it names.
struct Context<'a> {
    tree: LinkTree<'a>,
    /// Paths reached from a link at a protected path.
    reached: Reached<'a>,
    /// Guards whose resolution gave up: they protect every path.
    everywhere: u16,
    /// Forbidden paths the changes and links name, with their class.
    forbidden: Vec<(Vec<String>, ForbiddenClass)>,
}

impl<'a> Context<'a> {
    fn new(patch: &'a Patch) -> Context<'a> {
        let tree = LinkTree::after(patch);
        let mut reached = Reached::new();
        let mut everywhere = 0u16;
        let mut forbidden = Vec::new();
        let py_link = tree.links.iter().any(|(path, _)| is_py(path));
        for &(path, target) in &tree.links {
            let bits = [
                forbidden_link_class(path).map(Guard::Class),
                (is_test_config(path, || true) || is_py_test_config(path, || true))
                    .then_some(Guard::TestConfig),
                is_test_path(path).then_some(Guard::TestFile),
                (is_test_path(path) && is_py(path)).then_some(Guard::PyTestFile),
            ]
            .into_iter()
            .flatten()
            .fold(0u16, |bits, g| bits | guard_bit(g));
            if bits != 0 && !reached.resolve(&tree, path, target, bits) {
                everywhere |= bits;
                // It may have missed a link with a Python name.
                if py_link && bits & guard_bit(Guard::TestFile) != 0 {
                    everywhere |= guard_bit(Guard::PyTestFile);
                }
            }
        }
        // Last, so that no other guard depends on the budget it takes.
        if py_link && !reached.resolve_beneath_tests(&tree) {
            everywhere |= guard_bit(Guard::PyTestFile);
        }
        let changes = patch.changes.iter().map(|c| c.path.as_str());
        let links = tree.links.iter().map(|l| l.0);
        for (path, class) in changes
            .map(|path| (path, forbidden_class(path)))
            .chain(links.map(|path| (path, forbidden_link_class(path))))
        {
            if let Some(class) = class {
                forbidden.push((keys(path), class));
            }
        }
        Context {
            tree,
            reached,
            everywhere,
            forbidden,
        }
    }

    /// The guards that protect a change at `path`: a protected path at,
    /// above or beneath it, or a resolution that gave up.
    fn guards(&self, path: &str) -> impl Iterator<Item = Guard> + use<> {
        guards_of(self.reached.bits_for(path) | self.everywhere)
    }
}

/// A lexical walk over a path's components that refuses every position
/// that is a link of the tree after the fix.
struct Walk<'t, 'a> {
    tree: &'t LinkTree<'a>,
    nodes: Vec<Option<usize>>,
    components: Vec<&'t str>,
}

impl<'t, 'a> Walk<'t, 'a> {
    /// Starts at the parent directory of `path`, checking every prefix.
    fn at_parent_of(tree: &'t LinkTree<'a>, path: &'t str) -> Result<Walk<'t, 'a>, LinkProblem> {
        let mut walk = Walk {
            tree,
            nodes: Vec::new(),
            components: Vec::new(),
        };
        let mut components: Vec<&str> = path.split('/').collect();
        components.pop();
        for component in components {
            walk.push(component)?;
        }
        Ok(walk)
    }

    fn push(&mut self, component: &'t str) -> Result<(), LinkProblem> {
        let top = self.nodes.last().copied().unwrap_or(Some(ROOT));
        let node = self.tree.child(top, component);
        if !self.tree.targets(node).is_empty() {
            return Err(LinkProblem::ThroughLink);
        }
        self.nodes.push(node);
        self.components.push(component);
        Ok(())
    }

    fn pop(&mut self) -> Result<(), LinkProblem> {
        self.components.pop().ok_or(LinkProblem::Escapes)?;
        self.nodes.pop();
        Ok(())
    }
}

/// Whether a target component is one Windows trims to `.` or `..`: only
/// dots and spaces, other than `.` and `..` themselves.
fn windows_dots(component: &str) -> bool {
    !matches!(component, "" | "." | "..") && component.chars().all(|c| c == '.' || c == ' ')
}

/// The first problem of a symlink at `path` with `target` (ADR-013, D6).
fn symlink_problem(path: &str, target: &[u8], context: &Context<'_>) -> Option<LinkProblem> {
    let Ok(target) = core::str::from_utf8(target) else {
        return Some(LinkProblem::NotUtf8);
    };
    if target.len() > MAX_TARGET {
        return Some(LinkProblem::TooLong);
    }
    if target.starts_with('/') {
        return Some(LinkProblem::Absolute);
    }
    if target.contains(['\\', ':']) || target.split('/').any(windows_dots) {
        return Some(LinkProblem::WindowsForm);
    }
    let walked = Walk::at_parent_of(&context.tree, path).and_then(|mut walk| {
        for component in target.split('/') {
            match component {
                "" | "." => {}
                ".." => walk.pop()?,
                _ => walk.push(component)?,
            }
        }
        Ok(walk.components.join("/"))
    });
    let resolved = match walked {
        Err(problem) => return Some(problem),
        Ok(resolved) => resolved,
    };
    if let Some(class) = forbidden_link_class(&resolved) {
        return Some(LinkProblem::Into(class));
    }
    // The root holds `.git`; a directory above a forbidden path holds it.
    if resolved.is_empty() {
        return Some(LinkProblem::Encloses(ForbiddenClass::RepositoryMetadata));
    }
    let resolved = keys(&resolved);
    context
        .forbidden
        .iter()
        .filter(|(path, _)| path.len() > resolved.len() && overlaps(path, &resolved))
        .map(|(_, class)| *class)
        .min()
        .map(LinkProblem::Encloses)
}

/// The link family of one change: a symlink's own problem, or a regular
/// file beneath a link of the tree after the fix.
fn link_problem(change: &Change, context: &Context<'_>) -> Option<LinkProblem> {
    let after = change.after.as_ref()?;
    match after.kind {
        EntryKind::Symlink => symlink_problem(&change.path, &after.data, context),
        EntryKind::File | EntryKind::Executable => {
            Walk::at_parent_of(&context.tree, &change.path).err()
        }
        EntryKind::Gitlink => None,
    }
}

/// Whether a side is a regular file that names Vitest's in-source test
/// flag. Vitest runs a source file as a test only if its text holds this
/// literal (ADR-124, D6), so the bytes decide, text or not.
fn has_in_source_tests(entry: Option<&Entry>) -> bool {
    const FLAG: &[u8] = b"import.meta.vitest";
    entry.is_some_and(|e| is_regular(entry) && e.data.windows(FLAG.len()).any(|w| w == FLAG))
}

/// The `DisablesTests` reasons of one change, in [`TestDisabling`] order
/// (ADR-013, D7; ADR-124). At most 20: the markers of one language only,
/// and three more.
fn disabled_tests(change: &Change, guards: &[Guard], mut disables: impl FnMut(TestDisabling)) {
    let before = change.before.as_ref();
    let after = change.after.as_ref();
    let path = change.path.as_str();
    let (before_text, after_text) = (text(before), text(after));
    // What a link at a test path reaches is a JS/TS test file whatever its
    // name (ADR-013, D7), and a Python one when it or a link on the way has
    // a Python name (ADR-124, D7).
    let reached = guards.contains(&Guard::TestFile);
    let reached_py = guards.contains(&Guard::PyTestFile);
    let js = is_js_ts(path) || reached;
    let py = is_py(path) || reached_py;
    let js_tests = is_test_file(path) || reached;
    let py_tests = is_py_test_file(path) || reached_py || (py && reached);
    let unreadable = if is_component_file(path) {
        has_in_source_tests(before) || has_in_source_tests(after)
    } else {
        py && after_text.is_some_and(foreign_encoding)
    };
    if !unreadable {
        // A lower bound of the base's markers and an upper bound of the
        // after side's: only a net increase refuses.
        let mut named = false;
        if js {
            let was = before_text.map(|t| base_marker_counts(t, js_tests));
            let now = after_text.map(|t| marker_counts(t, js_tests));
            for marker in Marker::ALL {
                if at(now.as_ref(), marker.index()) > at(was.as_ref(), marker.index()) {
                    named = true;
                    disables(TestDisabling::Marker(marker));
                }
            }
        }
        if py && !named {
            let was = before_text.map(base_py_marker_counts);
            let now = after_text.map(py_marker_counts);
            for marker in PyMarker::ALL {
                if at(now.as_ref(), marker.index()) > at(was.as_ref(), marker.index()) {
                    disables(TestDisabling::PyMarker(marker));
                }
            }
        }
    }
    if js_tests || py_tests {
        if !is_regular(after) {
            disables(TestDisabling::DeletedTestFile);
        } else if is_regular(before) && !unreadable {
            // The base's count is an upper bound and the after side's a
            // lower bound; a side that is not text cannot be counted, so it
            // counts as a removal.
            let removed = match (before_text, after_text) {
                (Some(was), Some(now)) => {
                    (js_tests && after_declarations(now) < base_declarations(was))
                        || (py_tests && py_declarations(now).fewer_than(base_py_declarations(was)))
                }
                _ => true,
            };
            if removed {
                disables(TestDisabling::TestsRemoved);
            }
        }
    }
    let test_key = || {
        [before_text, after_text]
            .into_iter()
            .flatten()
            .any(has_test_key)
    };
    // A side that is not text may hold the section.
    let pytest_section = || {
        [before, after]
            .into_iter()
            .filter(|side| is_regular(*side))
            .any(|side| text(side).is_none_or(has_pytest_section))
    };
    if is_test_config(path, test_key)
        || is_py_test_config(path, pytest_section)
        || guards.contains(&Guard::TestConfig)
    {
        disables(TestDisabling::TestConfigChanged);
    }
    if unreadable {
        disables(TestDisabling::UnreadableTests);
    }
}

/// The count at `index`, 0 for an absent side.
fn at<const N: usize>(counts: Option<&[u32; N]>, index: usize) -> u32 {
    counts.and_then(|c| c.get(index).copied()).unwrap_or(0)
}

/// Step 5 of [`patch_policy`] for one change.
fn judge_change(
    index: usize,
    change: &Change,
    context: &Context<'_>,
    out: &mut Vec<PatchViolation>,
) {
    let before = change.before.as_ref();
    let after = change.after.as_ref();
    let guards: Vec<Guard> = context.guards(&change.path).collect();
    let guarded_class = guards
        .iter()
        .filter_map(|g| match g {
            Guard::Class(class) => Some(*class),
            Guard::TestConfig | Guard::TestFile | Guard::PyTestFile => None,
        })
        .min();
    let own_class = if is_link(before) || is_link(after) {
        forbidden_link_class(&change.path)
    } else {
        forbidden_class(&change.path)
    };
    if let Some(class) = own_class.or(guarded_class) {
        out.push(PatchViolation::Forbidden { index, class });
    }
    let gitlink = [before, after]
        .into_iter()
        .flatten()
        .any(|e| e.kind == EntryKind::Gitlink);
    if gitlink {
        out.push(PatchViolation::Gitlink { index });
    }
    if let Some(reason) = after
        .filter(|e| is_regular(Some(e)))
        .and_then(|e| not_text(&e.data))
    {
        out.push(PatchViolation::NotText { index, reason });
    }
    if let Some(problem) = link_problem(change, context) {
        out.push(PatchViolation::Link { index, problem });
    }
    disabled_tests(change, &guards, |reason| {
        out.push(PatchViolation::DisablesTests { index, reason });
    });
    let mut work = patch_directive::Work::default();
    for directive in patch_directive::refused(before, after, &mut work) {
        out.push(PatchViolation::SuppressesChecks { index, directive });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch_corpus::PY_SUITE;
    use alloc::format;

    fn entry(kind: EntryKind, data: &[u8]) -> Option<Entry> {
        Some(Entry {
            kind,
            data: data.to_vec(),
        })
    }

    fn file(text: &str) -> Option<Entry> {
        entry(EntryKind::File, text.as_bytes())
    }

    fn bytes(data: &[u8]) -> Option<Entry> {
        entry(EntryKind::File, data)
    }

    fn exe(text: &str) -> Option<Entry> {
        entry(EntryKind::Executable, text.as_bytes())
    }

    fn link(target: &str) -> Option<Entry> {
        entry(EntryKind::Symlink, target.as_bytes())
    }

    fn gitlink() -> Option<Entry> {
        entry(
            EntryKind::Gitlink,
            b"0123456789abcdef0123456789abcdef01234567",
        )
    }

    fn change(path: &str, before: Option<Entry>, after: Option<Entry>) -> Change {
        Change {
            path: String::from(path),
            before,
            after,
        }
    }

    fn add(path: &str, after: Option<Entry>) -> Change {
        change(path, None, after)
    }

    fn base_link(path: &str, target: &str) -> BaseLink {
        BaseLink {
            path: String::from(path),
            target: target.as_bytes().to_vec(),
        }
    }

    fn judge(changes: Vec<Change>) -> PatchVerdict {
        judge_with(changes, Vec::new())
    }

    fn judge_with(changes: Vec<Change>, base_links: Vec<BaseLink>) -> PatchVerdict {
        patch_policy(
            &Patch {
                changes,
                base_links,
            },
            &PatchLimits::DEFAULT,
        )
    }

    fn limits(files: u32, lines: u32) -> PatchLimits {
        PatchLimits {
            max_changed_files: NonZeroU32::new(files).expect("non-zero"),
            max_changed_lines: NonZeroU32::new(lines).expect("non-zero"),
            max_changed_bytes: PatchLimits::DEFAULT.max_changed_bytes,
        }
    }

    fn reject(violations: Vec<PatchViolation>) -> PatchVerdict {
        PatchVerdict::Reject(violations)
    }

    fn one(violation: PatchViolation) -> PatchVerdict {
        PatchVerdict::Reject(vec![violation])
    }

    fn numbered(prefix: &str, count: usize) -> String {
        (0..count).map(|k| format!("{prefix}{k}\n")).collect()
    }

    fn passes(verdict: &PatchVerdict) -> bool {
        matches!(verdict, PatchVerdict::Pass { .. })
    }

    #[test]
    fn empty_patch_is_rejected() {
        assert_eq!(judge(Vec::new()), one(PatchViolation::Empty));
        // Base links alone are no change.
        assert_eq!(
            judge_with(Vec::new(), vec![base_link("l", "a")]),
            one(PatchViolation::Empty)
        );
    }

    #[test]
    fn single_edit_passes_with_its_size() {
        assert_eq!(
            judge(vec![change("src/a.ts", file("a\n"), file("b\n"))]),
            PatchVerdict::Pass { files: 1, lines: 2 }
        );
    }

    #[test]
    fn file_limit_is_inclusive() {
        let adds = |count: usize| -> Vec<Change> {
            (0..count)
                .map(|k| add(&format!("f{k:02}"), file("x\n")))
                .collect()
        };
        assert_eq!(
            judge(adds(25)),
            PatchVerdict::Pass {
                files: 25,
                lines: 25
            }
        );
        // Nothing else is judged, not even a forbidden path or a
        // malformed change.
        let mut over = adds(25);
        over.push(add(".github/workflows/ci.yml", file("x\n")));
        over.push(add("f00", file("x\n")));
        assert_eq!(
            judge(over),
            one(PatchViolation::TooManyFiles {
                files: 27,
                limit: 25
            })
        );
        let tight = limits(1, 1000);
        let patch = |changes| Patch {
            changes,
            base_links: Vec::new(),
        };
        assert!(passes(&patch_policy(&patch(adds(1)), &tight)));
        assert_eq!(
            patch_policy(&patch(adds(2)), &tight),
            one(PatchViolation::TooManyFiles { files: 2, limit: 1 })
        );
    }

    #[test]
    fn line_limit_is_inclusive_across_files() {
        let a = |b_lines: usize| {
            vec![
                change("a.ts", file(&numbered("a", 250)), file(&numbered("b", 250))),
                add("b.ts", file(&numbered("c", b_lines))),
            ]
        };
        assert_eq!(
            judge(a(500)),
            PatchVerdict::Pass {
                files: 2,
                lines: 1000
            }
        );
        assert_eq!(
            judge(a(501)),
            one(PatchViolation::TooManyLines { limit: 1000 })
        );
        let edit = Patch {
            changes: vec![change("a", file("a"), file("b"))],
            base_links: Vec::new(),
        };
        assert_eq!(
            patch_policy(&edit, &limits(25, 1)),
            one(PatchViolation::TooManyLines { limit: 1 })
        );
        assert!(passes(&patch_policy(&edit, &limits(25, 2))));
    }

    #[test]
    fn line_counting_follows_git() {
        let size = |before: Option<Entry>, after: Option<Entry>| match judge(vec![change(
            "a.txt", before, after,
        )]) {
            PatchVerdict::Pass { lines, .. } => lines,
            other => panic!("{other:?}"),
        };
        assert_eq!(size(None, file("")), 0, "an empty added file");
        assert_eq!(size(None, file("a")), 1);
        assert_eq!(size(None, file("a\n")), 1);
        assert_eq!(size(None, file("\n")), 1);
        assert_eq!(size(None, file("a\nb")), 2);
        assert_eq!(size(file("a"), file("a\n")), 2);
        assert_eq!(size(file("a\r\nb\r\nc\r\n"), file("a\nb\nc\n")), 6);
        assert_eq!(size(file("a\nb\n"), None), 2, "a deletion");
        assert_eq!(size(None, link("b")), 1, "a symlink is one line");
        assert_eq!(
            size(file("b"), link("b")),
            2,
            "a type change shares no lines"
        );
    }

    #[test]
    fn reordered_lines_count() {
        let size = |before: &str, after: &str| match judge(vec![change(
            "a.txt",
            file(before),
            file(after),
        )]) {
            PatchVerdict::Pass { lines, .. } => lines,
            other => panic!("{other:?}"),
        };
        assert_eq!(size("a\nb\n", "b\na\n"), 2);
        let first = numbered("a", 10);
        let second = numbered("b", 10);
        assert_eq!(
            size(&format!("{first}{second}"), &format!("{second}{first}")),
            20
        );
    }

    #[test]
    fn mode_change_counts_no_lines() {
        assert_eq!(
            judge(vec![change("run.sh", file("echo\n"), exe("echo\n"))]),
            PatchVerdict::Pass { files: 1, lines: 0 }
        );
    }

    #[test]
    fn line_count_stops_past_the_limit() {
        assert_eq!(
            judge(vec![
                add("a.ts", file(&numbered("a", 600))),
                add("b.ts", file(&numbered("b", 600))),
            ]),
            one(PatchViolation::TooManyLines { limit: 1000 })
        );
    }

    #[test]
    fn unsorted_or_duplicate_paths_are_malformed() {
        let malformed = |index| {
            one(PatchViolation::Malformed {
                index,
                problem: ChangeProblem::OutOfOrder,
            })
        };
        assert_eq!(
            judge(vec![add("b", file("x\n")), add("a", file("x\n"))]),
            malformed(1)
        );
        assert_eq!(
            judge(vec![add("a", file("x\n")), add("a", file("y\n"))]),
            malformed(1)
        );
        // Byte order, not character order: "a/b" < "a0" since '/' < '0'.
        assert!(passes(&judge(vec![
            add("a/b", file("x\n")),
            add("a0", file("x\n"))
        ])));
    }

    #[test]
    fn malformed_patch_is_not_judged_further() {
        assert_eq!(
            judge(vec![
                add(".github/workflows/ci.yml", bytes(b"\0")),
                change("b", file("x\n"), file("x\n")),
            ]),
            one(PatchViolation::Malformed {
                index: 1,
                problem: ChangeProblem::NoChange,
            })
        );
        // Every problem is collected, changes first.
        assert_eq!(
            judge_with(
                vec![add("/a", file("x\n")), add("/a", link(""))],
                vec![base_link("z", ""), base_link("y", "a")]
            ),
            reject(vec![
                PatchViolation::Malformed {
                    index: 0,
                    problem: ChangeProblem::Path(CitationProblem::AbsolutePath),
                },
                PatchViolation::Malformed {
                    index: 1,
                    problem: ChangeProblem::OutOfOrder,
                },
                PatchViolation::Malformed {
                    index: 1,
                    problem: ChangeProblem::Path(CitationProblem::AbsolutePath),
                },
                PatchViolation::Malformed {
                    index: 1,
                    problem: ChangeProblem::EmptyLinkTarget,
                },
                PatchViolation::BaseLinkMalformed {
                    index: 0,
                    problem: ChangeProblem::EmptyLinkTarget,
                },
                PatchViolation::BaseLinkMalformed {
                    index: 1,
                    problem: ChangeProblem::OutOfOrder,
                },
            ])
        );
    }

    #[test]
    fn paths_follow_the_citation_rule() {
        for path in [
            "/a", "a\\b", "a\0b", "", " ", "\u{200B}", "a//b", "./a", "a/..", "a/",
        ] {
            let problem = path_problem(path).expect("the path is refused");
            assert_eq!(
                judge(vec![add(path, file("x\n"))]),
                one(PatchViolation::Malformed {
                    index: 0,
                    problem: ChangeProblem::Path(problem),
                }),
                "{path:?}"
            );
        }
        for path in ["~/x", "file:x"] {
            assert!(passes(&judge(vec![add(path, file("x\n"))])), "{path:?}");
        }
    }

    #[test]
    fn noop_change_is_malformed() {
        let noop = |index| {
            one(PatchViolation::Malformed {
                index,
                problem: ChangeProblem::NoChange,
            })
        };
        assert_eq!(judge(vec![change("a", file("x\n"), file("x\n"))]), noop(0));
        assert_eq!(judge(vec![change("a", None, None)]), noop(0));
    }

    #[test]
    fn link_target_empty_or_nul_is_malformed() {
        let malformed = |problem| one(PatchViolation::Malformed { index: 0, problem });
        assert_eq!(
            judge(vec![add("l", link(""))]),
            malformed(ChangeProblem::EmptyLinkTarget)
        );
        assert_eq!(
            judge(vec![add("l", link("a\0b"))]),
            malformed(ChangeProblem::NulInLinkTarget)
        );
        // The before side too; the base link it matches is malformed as
        // well.
        assert_eq!(
            judge_with(
                vec![change("l", link("a\0"), None)],
                vec![base_link("l", "a\0")]
            ),
            reject(vec![
                PatchViolation::Malformed {
                    index: 0,
                    problem: ChangeProblem::NulInLinkTarget,
                },
                PatchViolation::BaseLinkMalformed {
                    index: 0,
                    problem: ChangeProblem::NulInLinkTarget,
                },
            ])
        );
    }

    #[test]
    fn before_link_must_match_base_links() {
        let mismatch = one(PatchViolation::Malformed {
            index: 0,
            problem: ChangeProblem::BaseLinkMismatch,
        });
        assert_eq!(judge(vec![change("l", link("x"), None)]), mismatch);
        assert_eq!(
            judge_with(
                vec![change("l", link("x"), None)],
                vec![base_link("l", "y")]
            ),
            mismatch
        );
        assert_eq!(
            judge_with(
                vec![change("l", file("x\n"), None)],
                vec![base_link("l", "x")]
            ),
            mismatch
        );
        assert_eq!(
            judge_with(vec![add("l", file("x\n"))], vec![base_link("l", "x")]),
            mismatch
        );
        assert!(passes(&judge_with(
            vec![change("l", link("x"), file("x\n"))],
            vec![base_link("l", "x")]
        )));
    }

    #[test]
    fn base_links_are_validated() {
        let changes = || vec![add("src/a.ts", file("x\n"))];
        let malformed = |index, problem| one(PatchViolation::BaseLinkMalformed { index, problem });
        assert_eq!(
            judge_with(changes(), vec![base_link("b", "x"), base_link("a", "x")]),
            malformed(1, ChangeProblem::OutOfOrder)
        );
        assert_eq!(
            judge_with(changes(), vec![base_link("a", "x"), base_link("a", "x")]),
            malformed(1, ChangeProblem::OutOfOrder)
        );
        assert_eq!(
            judge_with(changes(), vec![base_link("/a", "x")]),
            malformed(0, ChangeProblem::Path(CitationProblem::AbsolutePath))
        );
        assert_eq!(
            judge_with(changes(), vec![base_link("a", "")]),
            malformed(0, ChangeProblem::EmptyLinkTarget)
        );
    }

    /// `n` base links named with a backslash, sorted, each with the one
    /// problem the path rule gives it.
    fn backslash_links(n: usize) -> Vec<BaseLink> {
        (0..n)
            .map(|k| base_link(&format!("lib\\link{k:05}.js"), "sum.js"))
            .collect()
    }

    /// A one-file fix of a regular file, which no base link touches.
    fn one_file_fix() -> Vec<Change> {
        vec![change("src/a.ts", file("x\n"), file("y\n"))]
    }

    /// The base-link part of step 3 names at most `MAX_NAMED_VIOLATIONS`
    /// violations and counts the rest in one `BaseLinksLeftOut`, the last
    /// violation (#408). No base link or well-formed ones give neither.
    #[test]
    fn base_link_violations_are_capped_in_the_policy() {
        assert_eq!(MAX_NAMED_VIOLATIONS, 32);
        assert!(passes(&judge_with(one_file_fix(), Vec::new())));
        assert!(passes(&judge_with(
            one_file_fix(),
            vec![base_link("a", "x"), base_link("b", "a")]
        )));
        for n in [1, 31, 32, 33, 40, 10_921] {
            let links = backslash_links(n);
            let all = base_link_violations(&links);
            assert_eq!(all.len(), n, "{n}");
            let named = n.min(MAX_NAMED_VIOLATIONS);
            let mut expected = all[..named].to_vec();
            if n > MAX_NAMED_VIOLATIONS {
                expected.push(PatchViolation::BaseLinksLeftOut {
                    count: n - MAX_NAMED_VIOLATIONS,
                });
            }
            assert_eq!(judge_with(one_file_fix(), links), reject(expected), "{n}");
        }
    }

    /// The cap counts violations, not links: 11 duplicate links after a
    /// well-formed one, each out of order, refused by the path rule and
    /// with an empty target, are 33 violations, so the eleventh link is
    /// named in part and one violation is counted.
    #[test]
    fn cap_counts_violations_not_links() {
        let mut links = vec![base_link("z", "x")];
        links.extend((0..11).map(|_| base_link("a\\b", "")));
        let all = base_link_violations(&links);
        assert_eq!(all.len(), 33);
        let mut expected = all[..32].to_vec();
        assert_eq!(
            expected[30..],
            [
                PatchViolation::BaseLinkMalformed {
                    index: 11,
                    problem: ChangeProblem::OutOfOrder,
                },
                PatchViolation::BaseLinkMalformed {
                    index: 11,
                    problem: ChangeProblem::Path(CitationProblem::Backslash),
                },
            ]
        );
        expected.push(PatchViolation::BaseLinksLeftOut { count: 1 });
        assert_eq!(judge_with(one_file_fix(), links), reject(expected));
    }

    /// Malformed changes come first and are not capped (25 changes give
    /// 74 of them); the base part after them is capped.
    #[test]
    fn capped_base_part_follows_malformed_changes() {
        let changes: Vec<Change> = (0..25).map(|_| add("/a", link(""))).collect();
        let PatchVerdict::Reject(violations) = judge_with(changes, backslash_links(40)) else {
            panic!("refused");
        };
        let changed = violations
            .iter()
            .take_while(|v| matches!(v, PatchViolation::Malformed { .. }))
            .count();
        assert_eq!(changed, 2 + 3 * 24);
        let mut base = base_link_violations(&backslash_links(40))[..32].to_vec();
        base.push(PatchViolation::BaseLinksLeftOut { count: 8 });
        assert_eq!(violations[changed..], base[..]);
    }

    /// The match of the changes against the base links is skipped on the
    /// whole list of base-link violations, not on the named part: a
    /// change at a base link's path that disagrees with it gives no
    /// `BaseLinkMismatch` on a capped base.
    #[test]
    fn capped_list_keeps_base_ok_false() {
        let mut links = backslash_links(40);
        links.push(base_link("m", "x"));
        let mut expected = base_link_violations(&links)[..32].to_vec();
        expected.push(PatchViolation::BaseLinksLeftOut { count: 8 });
        assert_eq!(
            judge_with(vec![add("m", file("x\n"))], links),
            reject(expected)
        );
        // The same change is a mismatch on a well-formed base.
        assert_eq!(
            judge_with(vec![add("l", file("x\n"))], vec![base_link("l", "x")]),
            one(PatchViolation::Malformed {
                index: 0,
                problem: ChangeProblem::BaseLinkMismatch,
            })
        );
    }

    fn class_of(path: &str) -> Option<ForbiddenClass> {
        match judge(vec![add(path, file("x\n"))]) {
            PatchVerdict::Pass { .. } => None,
            PatchVerdict::Reject(violations) => match violations.as_slice() {
                [PatchViolation::Forbidden { index: 0, class }] => Some(*class),
                other => panic!("{path:?}: {other:?}"),
            },
        }
    }

    #[test]
    fn forbidden_paths_by_class() {
        use ForbiddenClass::*;
        for (path, class) in [
            (".github/workflows/ci.yml", Ci),
            (".github/CODEOWNERS", Ci),
            (".github/dependabot.yml", Ci),
            (".gitlab/ci/x.yml", Ci),
            ("sub/.gitlab-ci.yml", Ci),
            (".circleci/config.yml", Ci),
            (".buildkite/pipeline.yml", Ci),
            (".azure-pipelines/x.yml", Ci),
            (".woodpecker/x.yml", Ci),
            (".travis.yml", Ci),
            ("Jenkinsfile", Ci),
            ("Jenkinsfile.release", Ci),
            ("azure-pipelines.yaml", Ci),
            ("bitbucket-pipelines.yml", Ci),
            (".drone.yml", Ci),
            (".woodpecker.yaml", Ci),
            ("appveyor.yml", Ci),
            (".appveyor.yml", Ci),
            (".cirrus.yml", Ci),
            ("Dockerfile", ContainerBuild),
            ("docker/Dockerfile.dev", ContainerBuild),
            ("api.Dockerfile", ContainerBuild),
            ("Containerfile", ContainerBuild),
            ("x.containerfile", ContainerBuild),
            (".dockerignore", ContainerBuild),
            (".containerignore", ContainerBuild),
            ("compose.yaml", ContainerBuild),
            ("compose.yml", ContainerBuild),
            ("docker-compose.yml", ContainerBuild),
            ("docker-compose.override.yml", ContainerBuild),
            ("deploy/compose.prod.yaml", ContainerBuild),
            ("CODEOWNERS", CodeOwners),
            ("docs/CODEOWNERS", CodeOwners),
            ("src/.gitattributes", GitConfig),
            (".gitmodules", GitConfig),
            (".git/config", RepositoryMetadata),
            ("a/.git/hooks/x", RepositoryMetadata),
            ("package.json", Dependencies),
            ("apps/web/package.json", Dependencies),
            ("pnpm-lock.yaml", Dependencies),
            ("pnpm-workspace.yaml", Dependencies),
            ("yarn.lock", Dependencies),
            ("package-lock.json", Dependencies),
            ("npm-shrinkwrap.json", Dependencies),
            (".yarnrc", Dependencies),
            (".yarnrc.yml", Dependencies),
            (".npmrc", Dependencies),
            (".pnpmfile.cjs", Dependencies),
            ("bun.lock", Dependencies),
            ("bun.lockb", Dependencies),
            (".yarn/releases/yarn.cjs", Dependencies),
        ] {
            assert_eq!(class_of(path), Some(class), "{path:?}");
        }
    }

    #[test]
    fn forbidden_path_rejects_every_change_kind() {
        let path = ".github/workflows/ci.yml";
        let forbidden = one(PatchViolation::Forbidden {
            index: 0,
            class: ForbiddenClass::Ci,
        });
        assert_eq!(judge(vec![add(path, file("x\n"))]), forbidden);
        assert_eq!(
            judge(vec![change(path, file("x\n"), file("y\n"))]),
            forbidden
        );
        assert_eq!(judge(vec![change(path, file("x\n"), None)]), forbidden);
    }

    #[test]
    fn forbidden_paths_fold_lookalikes() {
        use ForbiddenClass::*;
        for (path, class) in [
            (".GitHub/x", Ci),
            (".github./x", Ci),
            (".github /x", Ci),
            (".git\u{200B}hub/x", Ci),
            (".github\u{202E}/x", Ci),
            ("DOCKERFILE", ContainerBuild),
            ("Docker\u{FEFF}file", ContainerBuild),
            ("Docker\u{FB01}le", ContainerBuild),
            ("CODEOWNER\u{17F}", CodeOwners),
            ("DOC\u{212A}ERFILE", ContainerBuild),
            (".g\u{131}thub/x", Ci),
            (".G\u{130}THUB/x", Ci),
            ("Dockerfile:x", ContainerBuild),
            ("GIT~1/config", RepositoryMetadata),
            (".git::$INDEX_ALLOCATION/x", RepositoryMetadata),
        ] {
            assert_eq!(class_of(path), Some(class), "{path:?}");
        }
    }

    #[test]
    fn near_misses_are_content() {
        for path in [
            ".githubx/a",
            "github/workflows/x.yml",
            "dockerfile-notes.md",
            ".gitattributes.orig",
            "src/ci.ts",
            ".githu\u{042C}/x",
            "\u{FF24}ockerfile",
            "git~/x",
            "git~1a/x",
            "packages.json",
            "src/compose.ts",
            "docs/docker.md",
        ] {
            assert_eq!(class_of(path), None, "{path:?}");
        }
    }

    #[test]
    fn gitlink_changes_are_rejected() {
        let gitlink_at = one(PatchViolation::Gitlink { index: 0 });
        let mut other = gitlink();
        if let Some(e) = other.as_mut() {
            e.data = b"fedcba9876543210fedcba9876543210fedcba98".to_vec();
        }
        for (before, after) in [
            (None, gitlink()),
            (gitlink(), other),
            (gitlink(), None),
            (file("x\n"), gitlink()),
            (gitlink(), file("x\n")),
        ] {
            assert_eq!(judge(vec![change("vendor/lib", before, after)]), gitlink_at);
        }
    }

    fn not_text(reason: NotText) -> PatchVerdict {
        one(PatchViolation::NotText { index: 0, reason })
    }

    #[test]
    fn nul_anywhere_is_binary() {
        let mut late = vec![b'a'; 8_000];
        late.push(0);
        late.extend_from_slice(b"tail\n");
        for data in [&b"\0abc\n"[..], &late[..], &b"abc\0"[..]] {
            assert_eq!(
                judge(vec![add("a.txt", bytes(data))]),
                not_text(NotText::Nul)
            );
            assert_eq!(
                judge(vec![add("a.sh", entry(EntryKind::Executable, data))]),
                not_text(NotText::Nul)
            );
        }
    }

    #[test]
    fn invalid_utf8_is_binary() {
        for data in [
            &b"\xFF\n"[..],
            &b"ok \xE2\x82"[..],
            &b"\xC0\x80"[..],
            &b"\xED\xA0\x80"[..],
        ] {
            assert_eq!(
                judge(vec![add("a.txt", bytes(data))]),
                not_text(NotText::NotUtf8),
                "{data:?}"
            );
        }
    }

    #[test]
    fn bidi_controls_are_rejected() {
        for c in ['\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}'] {
            assert_eq!(
                judge(vec![add("a.ts", file(&format!("const a = 1; //{c}x\n")))]),
                not_text(NotText::BidiControl),
                "{c:?}"
            );
        }
    }

    #[test]
    fn bom_and_rtl_text_are_text() {
        for text in [
            "\u{FEFF}const a = 1;\n",
            "x\u{200E}y\u{200F}\n",
            "const s = '\u{645}\u{631}\u{62D}\u{628}\u{627}';\n",
        ] {
            assert!(passes(&judge(vec![add("a.ts", file(text))])), "{text:?}");
        }
    }

    #[test]
    fn binary_rule_checks_the_after_side() {
        assert!(passes(&judge(vec![change(
            "a.png",
            bytes(b"\x89PNG\0"),
            None
        )])));
        assert!(passes(&judge(vec![change(
            "a.txt",
            bytes(b"\xFF\0"),
            file("now text\n")
        )])));
        assert_eq!(
            judge(vec![change("a.txt", file("x\n"), bytes(b"\0"))]),
            not_text(NotText::Nul)
        );
    }

    fn link_problem(index: usize, problem: LinkProblem) -> PatchVerdict {
        one(PatchViolation::Link { index, problem })
    }

    #[test]
    fn inward_links_pass() {
        for (path, target) in [
            ("docs/README.md", "../README.md"),
            ("a", "b"),
            ("x/l", "../y/z"),
            ("x/l", "./"),
            ("x/l", "..//y/./z/"),
        ] {
            assert!(
                passes(&judge(vec![add(path, link(target))])),
                "{path} -> {target}"
            );
        }
    }

    #[test]
    fn outward_links_are_rejected() {
        assert_eq!(
            judge(vec![add("l", link("/etc/passwd"))]),
            link_problem(0, LinkProblem::Absolute)
        );
        for (path, target) in [
            ("l", "../x"),
            ("a/l", "../../x"),
            ("a/l", "../a/../../x"),
            ("l", ".."),
        ] {
            assert_eq!(
                judge(vec![add(path, link(target))]),
                link_problem(0, LinkProblem::Escapes),
                "{path} -> {target}"
            );
        }
    }

    #[test]
    fn windows_and_non_utf8_link_targets() {
        for target in [
            "..\\..\\x",
            "C:/x",
            "C:x",
            "file:///etc/passwd",
            ".. /x",
            "a/.../x",
            ". .",
        ] {
            assert_eq!(
                judge(vec![add("l", link(target))]),
                link_problem(0, LinkProblem::WindowsForm),
                "{target:?}"
            );
        }
        assert_eq!(
            judge(vec![add("l", entry(EntryKind::Symlink, b"a\xFF"))]),
            link_problem(0, LinkProblem::NotUtf8)
        );
    }

    #[test]
    fn link_target_length_bound() {
        let longest = format!("{}a", "a/".repeat(2047));
        assert_eq!(longest.len(), 4095);
        assert!(passes(&judge(vec![add("l", link(&longest))])));
        let too_long = "a/".repeat(2048);
        assert_eq!(too_long.len(), 4096);
        assert_eq!(
            judge(vec![add("l", link(&too_long))]),
            link_problem(0, LinkProblem::TooLong)
        );
    }

    #[test]
    fn links_never_resolve_through_links() {
        let through = link_problem(0, LinkProblem::ThroughLink);
        let etc = || vec![base_link("b", "/etc")];
        assert_eq!(judge_with(vec![add("a", link("b/passwd"))], etc()), through);
        assert_eq!(judge_with(vec![add("a", link("b/../c"))], etc()), through);
        assert_eq!(
            judge_with(vec![add("a", link("b"))], vec![base_link("b", "c")]),
            through,
            "an inward chain"
        );
        assert_eq!(
            judge_with(vec![add("a", link("B/x"))], vec![base_link("b", "c")]),
            through,
            "a case alias"
        );
        assert_eq!(
            judge_with(
                vec![add("a", link("x/b\u{200B}/y"))],
                vec![base_link("x/B", "c")]
            ),
            through,
            "an ignorable alias"
        );
        assert_eq!(
            judge(vec![add("a", link("a"))]),
            through,
            "a link to itself"
        );
        assert_eq!(
            judge(vec![add("l", link("d")), add("l/x", link("y"))]),
            link_problem(1, LinkProblem::ThroughLink),
            "a link beneath a link the patch adds"
        );
        assert_eq!(
            judge_with(vec![add("l/x", link("y"))], vec![base_link("l", "d")]),
            through,
            "a link beneath a base link"
        );
    }

    #[test]
    fn entries_beneath_an_after_link_are_rejected() {
        // Lexically `docs/workflows/evil.yml` is content; through the base
        // link `docs -> .github` it is a workflow.
        assert_eq!(
            judge_with(
                vec![add("docs/workflows/evil.yml", file("x\n"))],
                vec![base_link("docs", ".github")]
            ),
            link_problem(0, LinkProblem::ThroughLink)
        );
        assert_eq!(
            judge_with(
                vec![add("Docs/x.ts", file("x\n"))],
                vec![base_link("docs", "src")]
            ),
            link_problem(0, LinkProblem::ThroughLink)
        );
        // Deleting the link first makes `docs` a directory again.
        assert!(passes(&judge_with(
            vec![
                change("docs", link("src"), None),
                add("docs/x.ts", file("x\n"))
            ],
            vec![base_link("docs", "src")]
        )));
    }

    #[test]
    fn every_after_link_is_checked() {
        assert_eq!(
            judge_with(
                vec![change("l", link("a"), link("/etc"))],
                vec![base_link("l", "a")]
            ),
            link_problem(0, LinkProblem::Absolute),
            "a retarget"
        );
        assert!(
            passes(&judge_with(
                vec![change("l", link("/etc"), None)],
                vec![base_link("l", "/etc")]
            )),
            "a deleted link"
        );
        assert_eq!(
            judge(vec![change("l", file("x\n"), link("../x"))]),
            link_problem(0, LinkProblem::Escapes),
            "a file turned into a link"
        );
        assert!(
            passes(&judge_with(
                vec![add("src/a.ts", file("x\n"))],
                vec![base_link("o", "/etc")]
            )),
            "an untouched outward base link"
        );
    }

    #[test]
    fn deleted_base_link_no_longer_counts() {
        assert!(passes(&judge_with(
            vec![add("a", link("b/x")), change("b", link("c"), None)],
            vec![base_link("b", "c")]
        )));
    }

    #[test]
    fn links_into_forbidden_paths_are_rejected() {
        use ForbiddenClass::*;
        for (path, target, class) in [
            ("docs/wf", "../.github/workflows", Ci),
            ("x", ".git", RepositoryMetadata),
            ("x", ".GIT/config", RepositoryMetadata),
            ("x", "Dockerfile", ContainerBuild),
            ("x", "a/../.github.", Ci),
        ] {
            assert_eq!(
                judge(vec![add(path, link(target))]),
                link_problem(0, LinkProblem::Into(class)),
                "{path} -> {target}"
            );
        }
    }

    const SUITE: &str = "describe('totals', () => {\n  it('adds', () => {\n    expect(sum(1, 2)).toBe(3)\n  })\n  it('rounds', () => {\n    expect(sum(0.1, 0.2)).toBeCloseTo(0.3)\n  })\n})\n";

    fn with_line(line: &str) -> String {
        format!("{SUITE}{line}\n")
    }

    fn disables(index: usize, reason: TestDisabling) -> PatchViolation {
        PatchViolation::DisablesTests { index, reason }
    }

    fn marker_verdict(path: &str, line: &str) -> PatchVerdict {
        judge(vec![change(path, file(SUITE), file(&with_line(line)))])
    }

    #[test]
    fn markers_added_are_rejected() {
        use Marker::*;
        for (line, marker) in [
            ("it.skip('x', f)", Skip),
            ("describe.only('x', f)", Only),
            ("test.todo('x')", Todo),
            ("test.fixme('x', f)", Fixme),
            ("it.skipIf(c)('x', f)", SkipIf),
            ("it.runIf(c)('x', f)", RunIf),
            ("it.fails('x', f)", Fails),
            ("test.failing('x', f)", Failing),
            ("test.fail('x', f)", Fail),
            ("xit('x', f)", Xit),
            ("xtest('x', f)", Xtest),
            ("xdescribe('x', f)", Xdescribe),
            ("xcontext('x', f)", Xcontext),
            ("xspecify('x', f)", Xspecify),
            ("fit('x', f)", Fit),
            ("fdescribe('x', f)", Fdescribe),
            ("fcontext('x', f)", Fcontext),
            ("it['skip']('x', f)", Skip),
            ("it[`only`]('x', f)", Only),
            ("it?.skip('x', f)", Skip),
            ("it . skip ('x', f)", Skip),
            ("it./* c */skip('x', f)", Skip),
            ("it.// c\nskip('x', f)", Skip),
            ("const d = describe.skip;", Skip),
            ("test('x', { skip: true }, f)", Skip),
            ("it.sk\\u0069p('x', f)", Skip),
            ("it.sk\\u{69}p('x', f)", Skip),
            ("it.sk\\u{000069}p('x', f)", Skip),
            ("it['sk\\x69p']('x', f)", Skip),
            ("it.\u{A0}skip('x', f)", Skip),
            ("it\u{2028}.skip('x', f)", Skip),
        ] {
            assert_eq!(
                marker_verdict("src/totals.test.ts", line),
                one(disables(0, TestDisabling::Marker(marker))),
                "{line:?}"
            );
        }
    }

    #[test]
    fn marker_forms_by_file_class() {
        let skip = one(disables(0, TestDisabling::Marker(Marker::Skip)));
        // Member, call and bracket forms count in every JS/TS file.
        for line in ["it.skip('x', f)", "it['skip']('x', f)"] {
            assert_eq!(marker_verdict("src/helpers.ts", line), skip, "{line}");
        }
        assert_eq!(
            marker_verdict("src/helpers.ts", "xit('x', f)"),
            one(disables(0, TestDisabling::Marker(Marker::Xit)))
        );
        // The key form only in test files: Prisma pagination is not a skip.
        assert!(passes(&marker_verdict(
            "src/users.ts",
            "db.user.findMany({ skip: 10, take: 5 })"
        )));
        assert_eq!(
            marker_verdict(
                "src/users.test.ts",
                "db.user.findMany({ skip: 10, take: 5 })"
            ),
            skip
        );
    }

    /// Marker text in a file that is neither JS/TS nor Python, or in a
    /// component file without in-source tests, disables nothing (ADR-124,
    /// D6).
    #[test]
    fn marker_text_outside_test_code_passes() {
        for (path, line) in [
            ("docs/testing.md", "Use `it.skip(` to skip a test."),
            ("docs/testing.md", "Use `@pytest.mark.skip` to skip a test."),
            ("src/Totals.vue", "it.skip('x', f)"),
            ("src/Totals.svelte", "it.skip('x', f)"),
            ("tests/cases.json", "{\"skip\": \"xfail\"}"),
            ("src/a.pyi", "import.meta.vitest skipif"),
        ] {
            assert!(passes(&marker_verdict(path, line)), "{path}");
        }
    }

    #[test]
    fn markers_are_counted_per_name() {
        let with_skip = with_line("it.skip('old', f)");
        assert!(
            passes(&judge(vec![change(
                "a.test.ts",
                file(&with_skip),
                file(&with_skip.replace("toBe(3)", "toBe(4)"))
            )])),
            "an existing skip and an unrelated edit"
        );
        let moved = format!("it.skip('old', f)\n{SUITE}");
        assert!(
            passes(&judge(vec![change(
                "a.test.ts",
                file(&with_skip),
                file(&moved)
            )])),
            "a moved skip"
        );
        assert_eq!(
            judge(vec![change(
                "a.test.ts",
                file(&with_line("it.only('x', f)")),
                file(&with_line("it.skip('x', f)"))
            )]),
            one(disables(0, TestDisabling::Marker(Marker::Skip))),
            ".only to .skip"
        );
        assert_eq!(
            judge(vec![add("a.test.ts", file("it.skip"))]),
            one(disables(0, TestDisabling::Marker(Marker::Skip))),
            "last in the file without a newline"
        );
        assert_eq!(
            judge(vec![add("a.test.ts", file("xit('a', f)"))]),
            one(disables(0, TestDisabling::Marker(Marker::Xit))),
            "first in the file"
        );
    }

    #[test]
    fn marker_words_are_not_markers() {
        for line in [
            "it('should skip weekends', f)",
            "it('only admins', f)",
            "it('x', () => expect.fail())",
            "it('x', () => assert.fail())",
            "const skipped = 1",
            "it.onlyIf(c)",
            "it.sk\u{200D}ip('x', f)",
            "it.\u{FF53}\u{FF4B}\u{FF49}\u{FF50}('x', f)",
            "const todo = list.filter(f)",
        ] {
            assert!(passes(&marker_verdict("a.test.ts", line)), "{line:?}");
        }
    }

    #[test]
    fn new_test_file_is_checked_like_any() {
        assert!(passes(&judge(vec![add("src/totals.test.ts", file(SUITE))])));
        assert_eq!(
            judge(vec![add(
                "src/totals.test.ts",
                file(&with_line("it.skip('x', f)"))
            )]),
            one(disables(0, TestDisabling::Marker(Marker::Skip)))
        );
    }

    #[test]
    fn deleted_test_files_are_rejected() {
        for path in [
            "a.test.ts",
            "__tests__/x.ts",
            "e2e/a.spec.ts",
            "x.e2e-spec.ts",
        ] {
            assert_eq!(
                judge(vec![change(path, file(SUITE), None)]),
                one(disables(0, TestDisabling::DeletedTestFile)),
                "{path}"
            );
        }
        assert!(passes(&judge(vec![change("src/a.ts", file(SUITE), None)])));
        assert_eq!(
            judge(vec![change("a.test.ts", file(SUITE), link("b.test.ts"))]),
            one(disables(0, TestDisabling::DeletedTestFile)),
            "a test file turned into a symlink"
        );
        assert_eq!(
            judge(vec![change("a.test.ts", file(SUITE), link("/etc"))]),
            reject(vec![
                PatchViolation::Link {
                    index: 0,
                    problem: LinkProblem::Absolute,
                },
                disables(0, TestDisabling::DeletedTestFile),
            ])
        );
    }

    #[test]
    fn removed_or_commented_tests_are_rejected() {
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let edit = |after: String| judge(vec![change("a.test.ts", file(SUITE), file(&after))]);
        let rounds = "  it('rounds', () => {\n    expect(sum(0.1, 0.2)).toBeCloseTo(0.3)\n  })\n";
        assert!(SUITE.contains(rounds));
        assert_eq!(edit(SUITE.replace(rounds, "")), removed);
        assert_eq!(
            edit(SUITE.replace("  it('rounds'", "  // it('rounds'")),
            removed
        );
        assert_eq!(
            edit(SUITE.replace(rounds, &format!("  /*\n{rounds}  */\n"))),
            removed
        );
        assert!(passes(&edit(with_line("it('new', f)"))));
        assert!(passes(&edit(
            SUITE.replace("it('rounds'", "test.each([1])('rounds'")
        )));
        assert!(passes(&edit(with_line(
            "const u = 'http://x'; it('new', f)"
        ))));
        assert!(passes(&judge(vec![change(
            "src/a.ts",
            file(SUITE),
            file("x\n")
        )])));
    }

    #[test]
    fn test_runner_config_changes_are_rejected() {
        let changed = one(disables(0, TestDisabling::TestConfigChanged));
        for path in [
            "jest.config.ts",
            "vitest.config.mts",
            "vitest.workspace.ts",
            "playwright.config.ts",
            "cypress.config.js",
            ".mocharc.yml",
            "karma.conf.js",
        ] {
            assert_eq!(
                judge(vec![change(path, file("a\n"), file("b\n"))]),
                changed,
                "{path}"
            );
            assert_eq!(
                judge(vec![change(path, file("a\n"), None)]),
                changed,
                "{path}"
            );
        }
        let vite = |before: &str, after: &str| {
            judge(vec![change("vite.config.ts", file(before), file(after))])
        };
        assert!(passes(&vite(
            "export default { plugins: [] }\n",
            "export default { plugins: [a] }\n"
        )));
        assert_eq!(
            vite(
                "export default { test: { globals: true } }\n",
                "export default {}\n"
            ),
            changed
        );
        assert_eq!(
            vite(
                "export default {}\n",
                "export default { 'test': { exclude: ['**'] } }\n"
            ),
            changed
        );
    }

    /// `SuppressesChecks` comes after every `DisablesTests` of its change,
    /// in directive order, and changes stay in index order (ADR-081).
    #[test]
    fn violations_follow_disabled_tests_in_order() {
        let suppresses = |index, directive| PatchViolation::SuppressesChecks { index, directive };
        let verdict = judge(vec![
            change(
                "a.test.ts",
                file(SUITE),
                file(&format!(
                    "{SUITE}// eslint-disable-next-line @ts-expect-error\nit.skip('x', f)\n"
                )),
            ),
            change(
                "b.ts",
                file("b()\n"),
                file("// biome-ignore lint: x\nb()\n"),
            ),
            change(
                "jest.config.ts",
                file("a\n"),
                file("/* eslint-disable */\na\n"),
            ),
        ]);
        assert_eq!(
            verdict,
            reject(vec![
                disables(0, TestDisabling::Marker(Marker::Skip)),
                suppresses(0, Directive::TsExpectError),
                suppresses(0, Directive::EslintDisableNextLine),
                suppresses(1, Directive::BiomeIgnore),
                disables(2, TestDisabling::TestConfigChanged),
                suppresses(2, Directive::EslintDisable),
                // `a` is now covered for oxlint too (ADR-083 D2).
                suppresses(2, Directive::OxlintDisable),
            ])
        );
    }

    #[test]
    fn violations_are_ordered() {
        let patch = Patch {
            changes: vec![
                add("a/.github/w.ts", bytes(b"\0")),
                change(
                    "b.test.ts",
                    file(SUITE),
                    file(&format!("{SUITE}it.only('x', f)\nit.skip('y', f)\n")),
                ),
            ],
            base_links: Vec::new(),
        };
        let expected = reject(vec![
            PatchViolation::TooManyLines { limit: 1 },
            PatchViolation::Forbidden {
                index: 0,
                class: ForbiddenClass::Ci,
            },
            PatchViolation::NotText {
                index: 0,
                reason: NotText::Nul,
            },
            disables(1, TestDisabling::Marker(Marker::Skip)),
            disables(1, TestDisabling::Marker(Marker::Only)),
        ]);
        assert_eq!(patch_policy(&patch, &limits(25, 1)), expected);
        assert_eq!(patch_policy(&patch, &limits(25, 1)), expected);
    }

    // Review round 1 of PR #70.

    /// Item 1: a link at a forbidden path protects what it points to.
    #[test]
    fn links_at_forbidden_paths_protect_their_targets() {
        use ForbiddenClass::*;
        let edit = |path: &str| change(path, file("a\n"), file("b\n"));
        for (link, target, edited, class) in [
            (".npmrc", "config/npmrc", "config/npmrc", Dependencies),
            (".dockerignore", ".gitignore", ".gitignore", ContainerBuild),
            ("Jenkinsfile", "ci/build.groovy", "ci/build.groovy", Ci),
            (".github", "ci", "ci/workflows/x.yml", Ci),
            ("docs/CODEOWNERS", "../owners.txt", "owners.txt", CodeOwners),
        ] {
            assert_eq!(
                judge_with(vec![edit(edited)], vec![base_link(link, target)]),
                one(PatchViolation::Forbidden { index: 0, class }),
                "{link} -> {target}, edit {edited}"
            );
        }
        assert_eq!(
            judge_with(
                vec![edit("config/vitest.ts")],
                vec![base_link("vitest.config.ts", "config/vitest.ts")]
            ),
            one(disables(0, TestDisabling::TestConfigChanged))
        );
        // Through a chain of links, and at every link the chain passes.
        let chain = || vec![base_link(".npmrc", "cfg"), base_link("cfg", "config/npmrc")];
        for edited in ["config/npmrc", "config"] {
            assert_eq!(
                judge_with(vec![edit(edited)], chain()),
                one(PatchViolation::Forbidden {
                    index: 0,
                    class: Dependencies
                }),
                "{edited}"
            );
        }
        assert_eq!(
            judge_with(
                vec![change("cfg", link("config/npmrc"), link("elsewhere"))],
                chain()
            ),
            one(PatchViolation::Forbidden {
                index: 0,
                class: Dependencies
            }),
            "retargeting a link the chain passes"
        );
        // A link the patch adds at a forbidden path protects its target too.
        assert_eq!(
            judge(vec![add(".npmrc", link("npmrc.txt")), edit("npmrc.txt")]),
            reject(vec![
                PatchViolation::Forbidden {
                    index: 0,
                    class: Dependencies
                },
                PatchViolation::Forbidden {
                    index: 1,
                    class: Dependencies
                },
            ])
        );
        // Unrelated paths, loops and outward links protect nothing.
        assert!(passes(&judge_with(
            vec![edit("src/a.ts")],
            vec![
                base_link(".npmrc", "loop"),
                base_link("Dockerfile", "/etc/x"),
                base_link("Jenkinsfile", "../x"),
                base_link("loop", ".npmrc"),
            ]
        )));
    }

    /// Item 1: a resolution that branches past the state cap protects
    /// every path.
    #[test]
    fn protected_resolution_gives_up_closed() {
        // Twenty non-ASCII links share one alias key, and each points back
        // through it: the resolution branches twenty ways per hop.
        let mut links = vec![base_link(".npmrc", "\u{E0}/x")];
        for k in 0..20u32 {
            let name = char::from_u32(0xE0 + k).expect("a letter");
            links.push(base_link(&format!("{name}"), "\u{E0}/x"));
        }
        links.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(
            judge_with(vec![change("src/a.ts", file("a\n"), file("b\n"))], links),
            one(PatchViolation::Forbidden {
                index: 0,
                class: ForbiddenClass::Dependencies
            })
        );
    }

    /// Item 2: non-ASCII components alias each other for links.
    #[test]
    fn non_ascii_components_alias_links() {
        let through = link_problem(0, LinkProblem::ThroughLink);
        for (link, file_path) in [
            ("\u{C4}", "\u{E4}/workflows/ci.yml"),
            ("\u{E4}", "\u{C4}/workflows/ci.yml"),
            ("caf\u{E9}", "cafe\u{301}/workflows/ci.yml"),
            ("cafe\u{301}", "caf\u{E9}/workflows/ci.yml"),
        ] {
            assert_eq!(
                judge_with(
                    vec![add(file_path, file("x\n"))],
                    vec![base_link(link, ".github")]
                ),
                through,
                "{link:?} {file_path:?}"
            );
        }
        // ASCII names still alias by case only.
        assert!(passes(&judge_with(
            vec![add("docs2/x.ts", file("x\n"))],
            vec![base_link("docs", "src")]
        )));
    }

    /// Items 3, 4 and 6: the base counts an upper bound of its tests, the
    /// after side a lower bound.
    #[test]
    fn declaration_counts_are_bounded() {
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let edit = |before: &str, after: &str| {
            judge(vec![change("e2e/x.spec.ts", file(before), file(after))])
        };
        let three = "test('a', f)\ntest('b', f)\ntest('c', f)\n";
        // A comment opener in a base string hides no base test.
        let api = format!("const api = '/api/*'\n{three}");
        assert_eq!(edit(&api, "const api = '/api/*'\ntest('a', f)\n"), removed);
        // A test inside a string or template does not offset a deletion.
        assert_eq!(
            edit(
                three,
                "test('a', f)\ntest('b', f)\nconst s = \"test('c', f)\"\n"
            ),
            removed
        );
        assert_eq!(
            edit(
                three,
                "test('a', f)\ntest('b', f)\nconst s = `\ntest('c', f)\n`\n"
            ),
            removed
        );
        // HTML-like comments comment a test out.
        for hidden in ["--> test('c', f)", "<!-- test('c', f)"] {
            assert_eq!(
                edit(three, &format!("test('a', f)\ntest('b', f)\n{hidden}\n")),
                removed,
                "{hidden}"
            );
        }
        // An unrelated edit next to such strings passes.
        assert!(passes(&edit(&api, &format!("{api}// note\n"))));
    }

    /// Item 6: a test file whose base or after side is not text cannot be
    /// counted, so it counts as a removal.
    #[test]
    fn test_files_that_are_not_text_count_as_removed() {
        let removed = disables(0, TestDisabling::TestsRemoved);
        assert_eq!(
            judge(vec![change(
                "src/a.test.ts",
                bytes(b"test('a', f)\ntest('b', f)\n// caf\xE9\n"),
                file("test('a', f)\n")
            )]),
            one(removed.clone())
        );
        assert_eq!(
            judge(vec![change(
                "src/a.test.ts",
                file("test('a', f)\n"),
                bytes(b"test('a', f)\0")
            )]),
            reject(vec![
                PatchViolation::NotText {
                    index: 0,
                    reason: NotText::Nul
                },
                removed,
            ])
        );
    }

    /// Item 5: the shorthand `{ test }` is a Vitest key.
    #[test]
    fn vite_shorthand_test_key_counts() {
        assert_eq!(
            judge(vec![change(
                "vite.config.ts",
                file(
                    "const test = { include: ['src'] }\nexport default defineConfig({ plugins: [], test })\n"
                ),
                file(
                    "const test = { include: ['none'] }\nexport default defineConfig({ plugins: [], test })\n"
                )
            )]),
            one(disables(0, TestDisabling::TestConfigChanged))
        );
    }

    /// Item 8: call markers accept the member rule's separators.
    #[test]
    fn call_markers_accept_separators() {
        for line in [
            "fit?.('b', f)",
            "fit/**/('b', f)",
            "fit!('b', f)",
            "xit?.('b', f)",
        ] {
            let marker = if line.starts_with('x') {
                Marker::Xit
            } else {
                Marker::Fit
            };
            assert_eq!(
                marker_verdict("src/totals.test.ts", line),
                one(disables(0, TestDisabling::Marker(marker))),
                "{line}"
            );
        }
    }

    /// Item 9: a link to the root or above a known forbidden path.
    #[test]
    fn links_enclosing_forbidden_paths_are_rejected() {
        use ForbiddenClass::*;
        for (path, target) in [
            ("x", "."),
            ("docs/x", ".."),
            ("x", ".github/.."),
            ("a/b/l", "../.."),
        ] {
            assert_eq!(
                judge(vec![add(path, link(target))]),
                link_problem(0, LinkProblem::Encloses(RepositoryMetadata)),
                "{path} -> {target}"
            );
        }
        assert_eq!(
            judge(vec![
                add("apps/web/Dockerfile", file("x\n")),
                add("l", link("apps"))
            ]),
            reject(vec![
                PatchViolation::Forbidden {
                    index: 0,
                    class: ContainerBuild
                },
                PatchViolation::Link {
                    index: 1,
                    problem: LinkProblem::Encloses(ContainerBuild)
                },
            ])
        );
        assert_eq!(
            judge_with(
                vec![add("l", link("apps/web"))],
                vec![base_link("apps/web/package.json", "../p.json")]
            ),
            link_problem(0, LinkProblem::Encloses(Dependencies))
        );
        // A directory above nothing forbidden that the patch names passes.
        assert!(passes(&judge(vec![add("l", link("src/lib"))])));
    }

    /// Item 10: a byte budget next to the line budget.
    #[test]
    fn byte_budget_bounds_long_lines() {
        let over = one(PatchViolation::TooManyBytes { limit: 42_000 });
        assert_eq!(
            judge(vec![add("dist/app.js", file(&"x".repeat(42_001)))]),
            over
        );
        assert_eq!(
            judge(vec![add("dist/app.js", file(&"x".repeat(42_000)))]),
            PatchVerdict::Pass { files: 1, lines: 1 }
        );
        // Across files, and only the changed lines count.
        let base: String = (0..2_000).map(|k| format!("line {k:05}\n")).collect();
        let edited = base.replacen("line 01000\n", "line 01000 edited\n", 1);
        assert!(passes(&judge(vec![change(
            "big.txt",
            file(&base),
            file(&edited)
        )])));
        assert_eq!(
            judge(vec![
                add("a.js", file(&"x".repeat(21_000))),
                add("b.js", file(&"y".repeat(21_001)))
            ]),
            over
        );
    }

    /// Markers count as a net increase, so the base's count is a lower
    /// bound (markers in code under both readings only) and the after
    /// side's an upper bound (every occurrence): deleting a marker the base
    /// holds in a comment or a string cannot offset a real one.
    #[test]
    fn base_markers_outside_code_do_not_offset() {
        let skip = one(disables(0, TestDisabling::Marker(Marker::Skip)));
        for hidden in [
            "// it.skip('a', f)",
            "/* it.skip('a', f) */",
            "const note = 'it.skip(a)'",
            "const t = `it.skip('a', f)`",
            "<!-- it.skip('a', f)",
        ] {
            assert_eq!(
                judge(vec![change(
                    "src/totals.test.ts",
                    file(&with_line(hidden)),
                    file(&with_line("it.skip('b', f)"))
                )]),
                skip,
                "{hidden}"
            );
        }
        // A real base marker in code still offsets, in every form.
        for real in [
            "it.skip('a', f)",
            "it['skip']('a', f)",
            "test('x', { skip: true }, f)",
        ] {
            assert!(
                passes(&judge(vec![change(
                    "src/totals.test.ts",
                    file(&with_line(real)),
                    file(&with_line(
                        &real.replace("'a'", "'b'").replace("'x'", "'y'")
                    ))
                )])),
                "{real}"
            );
        }
    }

    // Review round 2 of PR #70.

    /// Item 1: a fake test inside an after-side string never counts, in
    /// every string form JS defines, and `/` after any word is ambiguous.
    #[test]
    fn after_strings_hide_no_declarations() {
        let before = "import { test } from 'vitest';\ntest('a', () => {});\ntest('b', () => {});\n";
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        for extra in [
            "const s = '\\u0027test(\"b\", () => {})\\u0027';\n",
            "const s = '\\x27test(\"b\", () => {})\\x27';\n",
            "const s = 'x\\\r\ntest(\"b\", () => {})';\n",
            "const s = 'x\\\ntest(\"b\", () => {})';\n",
            "const s = 'x\u{2028}test(\"b\", () => {})';\n",
            "const s = 'x\u{2029}test(\"b\", () => {})';\n",
            "function g() { return aw\u{61}it /'/ + 'test(\"b\", () => {})'; }\n",
            "function* g() { yield /'/ + 'test(\"b\", () => {})'; }\n",
            "const t = typeof /'/ + 'test(\"b\", () => {})';\n",
            "const s = `\\u0060test(\"b\", () => {})\\u0060`;\n",
            "const s = `\\`test(\"b\", () => {})\\``;\n",
            "const s = 'test(\"b\", () => {})';\n",
        ] {
            let after =
                format!("import {{ test }} from 'vitest';\ntest('a', () => {{}});\n{extra}");
            assert_eq!(
                judge(vec![change("src/a.test.ts", file(before), file(&after))]),
                removed,
                "{extra:?}"
            );
        }
        // An escaped identifier in code is still a declaration.
        let escaped =
            "import { test } from 'vitest';\ntest('a', () => {});\n\\u0074est('b', () => {});\n";
        assert!(passes(&judge(vec![change(
            "src/a.test.ts",
            file(before),
            file(escaped)
        )])));
    }

    /// Item 3: a name that aliases a link is also read as the real
    /// directory of that name.
    #[test]
    fn protected_walk_keeps_the_directory_reading() {
        let links = || {
            vec![
                base_link(".npmrc", "config/../real/npmrc"),
                base_link("Config", "x/y"),
            ]
        };
        assert_eq!(
            judge_with(
                vec![change("real/npmrc", file("a\n"), file("b\n"))],
                links()
            ),
            one(PatchViolation::Forbidden {
                index: 0,
                class: ForbiddenClass::Dependencies
            })
        );
        // The link reading still counts too.
        let through = || {
            vec![
                base_link(".npmrc", "config/npmrc"),
                base_link("Config", "x"),
            ]
        };
        assert_eq!(
            judge_with(vec![change("x/npmrc", file("a\n"), file("b\n"))], through()),
            one(PatchViolation::Forbidden {
                index: 0,
                class: ForbiddenClass::Dependencies
            })
        );
    }

    /// Item 4: a link at a test file or test directory makes what it
    /// reaches a test file.
    #[test]
    fn links_at_test_paths_protect_their_targets() {
        let suite = "test('a', () => {});\ntest('b', () => {});\n";
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let edit = || {
            vec![change(
                "shared/cases.ts",
                file(suite),
                file("test('a', () => {});\n"),
            )]
        };
        assert_eq!(
            judge_with(
                edit(),
                vec![base_link("src/a.test.ts", "../shared/cases.ts")]
            ),
            removed
        );
        assert_eq!(
            judge_with(edit(), vec![base_link("tests", "shared")]),
            removed
        );
        assert_eq!(
            judge_with(
                vec![change(
                    "shared/cases.ts",
                    file(suite),
                    file(&format!("{suite}it.skip('c', f)\n"))
                )],
                vec![base_link("tests", "shared")]
            ),
            one(disables(0, TestDisabling::Marker(Marker::Skip)))
        );
        assert_eq!(
            judge_with(
                vec![change("shared/cases.ts", file(suite), None)],
                vec![base_link("tests", "shared")]
            ),
            one(disables(0, TestDisabling::DeletedTestFile))
        );
        // A link at an ordinary path protects nothing.
        assert!(passes(&judge_with(
            edit(),
            vec![base_link("src/cases.ts", "../shared/cases.ts")]
        )));
    }

    /// Item 5: a backslash in a protected link's target is also read as a
    /// separator.
    #[test]
    fn protected_targets_split_on_backslash() {
        for target in ["config\\npmrc", "config\\sub/..\\npmrc"] {
            assert_eq!(
                judge_with(
                    vec![change("config/npmrc", file("a\n"), file("b\n"))],
                    vec![base_link(".npmrc", target)]
                ),
                one(PatchViolation::Forbidden {
                    index: 0,
                    class: ForbiddenClass::Dependencies
                }),
                "{target:?}"
            );
        }
    }

    // Review round 3 of PR #70.

    /// Item 1: `/` after any token that can end an expression is ambiguous,
    /// and a hashbang line is a comment on the after side.
    #[test]
    fn slash_after_any_expression_end_is_ambiguous() {
        let before = "import { test } from 'vitest';\ntest('a', () => {});\ntest('b', () => {});\n";
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let head = "import { test } from 'vitest';\ntest('a', () => {});\n";
        let fake = "const s = '/test(\"b\", () => {})//';";
        for line in [
            format!("let x = 0; x++ / 2; {fake}"),
            format!("let x = 0; x-- / 2; {fake}"),
            format!("let x: number | undefined = 4; const y = x! / 2; {fake}"),
            format!("const y = [1][0] / 2; {fake}"),
            format!("const y = 'a'.length / 2; {fake}"),
            format!("const y = `a` / 2; {fake}"),
        ] {
            assert_eq!(
                judge(vec![change(
                    "src/a.test.ts",
                    file(before),
                    file(&format!("{head}{line}\n"))
                )]),
                removed,
                "{line}"
            );
        }
        let hashbang = format!("#!/x/ test(\"b\", () => {{}})\n{head}");
        assert_eq!(
            judge(vec![change("src/a.test.ts", file(before), file(&hashbang))]),
            removed
        );
        // The base reads a hashbang line as code: its count stays an upper
        // bound, so keeping the line passes.
        let base = format!("#!/usr/bin/node\n{before}");
        assert!(passes(&judge(vec![change(
            "src/a.test.ts",
            file(&base),
            file(&format!("{base}// note\n"))
        )])));
    }

    /// Item 2: the protected-link walk has a per-patch budget of
    /// components; past it, or at a target over 4,095 bytes, every path is
    /// protected.
    #[test]
    fn protected_walk_budget_fails_closed() {
        let deps = |index| PatchViolation::Forbidden {
            index,
            class: ForbiddenClass::Dependencies,
        };
        // A guard link through an over-long target.
        let long = "x/".repeat(2048);
        assert_eq!(
            judge_with(
                vec![change("src/a.ts", file("a\n"), file("b\n"))],
                vec![base_link(".npmrc", "x"), base_link("x", &long)]
            ),
            one(deps(0))
        );
        // Guard links whose walks together pass the budget.
        let deep = format!("{}npmrc", "d/".repeat(2040));
        let mut links: Vec<BaseLink> = (0..600)
            .map(|k| base_link(&format!("p{k:03}/.npmrc"), &format!("../{deep}")))
            .collect();
        links.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(
            judge_with(vec![change("src/a.ts", file("a\n"), file("b\n"))], links),
            one(deps(0))
        );
    }

    // The work bound of review round 3 of PR #70 (item 2), counted instead
    // of timed (#125). The counts are private fields of `Reached`: `steps`
    // is the byte budget left of `MAX_STEPS`, `places` the arena. A
    // refactor of either keeps a counter these tests can read.

    /// Links whose walk branches: every name `a{i}` aliases the links
    /// `a{i}` and `A{i}`, both to `a{i + 1}`, so each level doubles the
    /// states, down to `end` at depth 13; and the guard
    /// `p/package.json -> ../a0`.
    fn branching_links() -> Patch {
        let mut links = Vec::new();
        for i in 0..12 {
            let next = format!("a{}", i + 1);
            links.push(base_link(&format!("a{i}"), &next));
            links.push(base_link(&format!("A{i}"), &next));
        }
        links.push(base_link("a12", "end"));
        links.push(base_link("A12", "end"));
        links.push(base_link("p/package.json", "../a0"));
        links.sort_by(|a, b| a.path.cmp(&b.path));
        Patch {
            changes: Vec::new(),
            base_links: links,
        }
    }

    /// A branching walk stops at `MAX_STATES` (ADR-013, D6), long before
    /// the byte budget. Depth 13 stays under `MAX_HOPS` (40), so only the
    /// state cap can stop the walk early; without it the walk ends on its
    /// own with every path marked, and without both caps (the PR #70
    /// regression) too.
    #[test]
    fn protected_walk_state_cap_stops_branching() {
        let patch = branching_links();
        let tree = LinkTree::after(&patch);
        let mut reached = Reached::new();
        let ok = reached.resolve(&tree, "p/package.json", b"../a0", 1);
        let charged = MAX_STEPS - reached.steps;
        let places = reached.places.len();
        assert!(
            !ok,
            "the walk did not give up: {charged} bytes, {places} places"
        );
        assert!(
            charged < 4_096,
            "the byte budget stopped it: {charged} bytes"
        );
        assert!(places <= 64, "{places} places");
    }

    /// The two review shapes of PR #70 give up within the byte budget
    /// (ADR-013, D6), as the clock-free test in `boneli-replay-check`
    /// builds them: links `X` and `x` to `x/` repeated, and guards
    /// `pNN/package.json -> ../x`. 20,000 components make a 40 KB target,
    /// over `MAX_TARGET`, so the walk gives up before it reads any of it;
    /// 23 guards over 2,047 components exhaust the budget on the first
    /// guard, and the other 22 still give up.
    #[test]
    fn protected_walk_cost_is_bounded_on_the_review_shapes() {
        // The review shapes end only through the caps: without one, or
        // with a budget that followed links do not drain, the second
        // shape runs for minutes. Both caps are checked on finite walks
        // first, so such a change fails here by assertion.
        let finite = branching_links();
        let tree = LinkTree::after(&finite);
        assert!(
            !Reached::new().resolve(&tree, "p/package.json", b"../a0", 1),
            "the state cap does not stop a branching walk"
        );
        let mut drained = Reached::new();
        drained.steps = 8;
        assert!(
            !drained.resolve(&tree, "p/package.json", b"../end/a/b/c", 1),
            "the byte budget does not stop a straight walk"
        );
        // Through a followed link: `p`, `..` and `q` (7 bytes) fit, the
        // target `end/a/b/c` of `q` (10 bytes) does not.
        let followed = Patch {
            changes: Vec::new(),
            base_links: vec![
                base_link("p/package.json", "../q"),
                base_link("q", "end/a/b/c"),
            ],
        };
        let tree = LinkTree::after(&followed);
        let mut drained = Reached::new();
        drained.steps = 8;
        assert!(
            !drained.resolve(&tree, "p/package.json", b"../q", 1),
            "the byte budget does not stop a walk through a followed link"
        );
        for (k, guards) in [(20_000, 1), (2_047, 1), (2_047, 23)] {
            let target = "x/".repeat(k);
            let mut changes = vec![add("X", link(&target)), add("x", link(&target))];
            for g in 0..guards {
                changes.push(add(&format!("p{g:02}/package.json"), link("../x")));
            }
            changes.sort_by(|a, b| a.path.cmp(&b.path));
            let patch = Patch {
                changes,
                base_links: Vec::new(),
            };
            let ctx = Context::new(&patch);
            let charged = MAX_STEPS - ctx.reached.steps;
            let places = ctx.reached.places.len();
            assert!(
                ctx.everywhere & guard_bit(Guard::Class(ForbiddenClass::Dependencies)) != 0,
                "{guards} guards over {k}: the walk did not give up"
            );
            // The first guard's walk through the followed links `X` and
            // `x` drains the budget: less than one longest target is left,
            // with that guard alone as with all 23.
            if k == 2_047 {
                assert!(
                    charged > MAX_STEPS - MAX_TARGET - 1,
                    "{guards} guards over {k}: the budget was not drained: \
                     {charged} bytes, {places} places"
                );
            }
            // The over-long target stops the walk where it is met, after
            // `p00`, `..` and `x` (9 bytes), not after a walk of it.
            if k == 20_000 {
                assert!(
                    charged < 4_096,
                    "the 40 KB target was walked: {charged} bytes"
                );
            }
        }
    }

    /// Every followed link is charged, up to the last hop `MAX_HOPS` allows,
    /// not only the first few: a straight chain `p/package.json -> ../l0`,
    /// `l{i} -> l{i+1}`, `l39 -> end` takes hops 1 to 40 (`MAX_HOPS`)
    /// without branching, so the charge is exact. A budget that stops charging at some hop lets
    /// the review shapes run on to the state cap and fails here at once.
    #[test]
    fn protected_walk_charges_every_hop() {
        let mut links = vec![base_link("p/package.json", "../l0")];
        let mut expected = "p".len() + 1 + "..".len() + 1 + "l0".len() + 1;
        for i in 0..MAX_HOPS {
            let next = if i == MAX_HOPS - 1 {
                String::from("end")
            } else {
                format!("l{}", i + 1)
            };
            expected += next.len() + 1;
            links.push(base_link(&format!("l{i}"), &next));
        }
        links.sort_by(|a, b| a.path.cmp(&b.path));
        let patch = Patch {
            changes: Vec::new(),
            base_links: links,
        };
        let tree = LinkTree::after(&patch);
        let mut reached = Reached::new();
        assert!(reached.resolve(&tree, "p/package.json", b"../l0", 1));
        assert_eq!(MAX_STEPS - reached.steps, expected, "a hop went uncharged");
    }

    /// Components that do nothing are charged too: the same chain with
    /// `l{i} -> .//l{i+1}` charges `.`, the empty component and the name on
    /// every hop. Skipping the charge for `""` and `.` leaves a target of
    /// slashes free, and across guards nothing else bounds that walk.
    #[test]
    fn protected_walk_charges_empty_and_dot_components() {
        let mut links = vec![base_link("p/package.json", "../l0")];
        let mut expected = "p".len() + 1 + "..".len() + 1 + "l0".len() + 1;
        for i in 0..MAX_HOPS {
            let next = if i == MAX_HOPS - 1 {
                String::from("end")
            } else {
                format!("l{}", i + 1)
            };
            expected += ".".len() + 1 + "".len() + 1 + next.len() + 1;
            links.push(base_link(&format!("l{i}"), &format!(".//{next}")));
        }
        links.sort_by(|a, b| a.path.cmp(&b.path));
        let patch = Patch {
            changes: Vec::new(),
            base_links: links,
        };
        let tree = LinkTree::after(&patch);
        let mut reached = Reached::new();
        assert!(reached.resolve(&tree, "p/package.json", b"../l0", 1));
        assert_eq!(
            MAX_STEPS - reached.steps,
            expected,
            "a component went uncharged"
        );
    }

    /// States are counted when they are made, not when they are taken off
    /// the stack: 24 aliasing links, each `\u{E0}/../` repeated, fan every
    /// component out 24 ways, so the cap is reached inside the first
    /// followed target, long before that target is walked. Counting on pop
    /// lets the stack grow past the cap and the charge run to the budget.
    #[test]
    fn protected_walk_counts_states_when_made() {
        let target = "\u{E0}/../".repeat(20);
        let mut links: Vec<BaseLink> = (0..24u32)
            .map(|k| {
                let name = char::from_u32(0xE0 + k).expect("a letter");
                base_link(&String::from(name), &target)
            })
            .collect();
        links.push(base_link(".npmrc", "\u{E0}"));
        links.sort_by(|a, b| a.path.cmp(&b.path));
        let patch = Patch {
            changes: Vec::new(),
            base_links: links,
        };
        let tree = LinkTree::after(&patch);
        let mut reached = Reached::new();
        assert!(!reached.resolve(&tree, ".npmrc", "\u{E0}".as_bytes(), 1));
        let charged = MAX_STEPS - reached.steps;
        assert!(charged < 1_024, "states counted late: {charged} bytes");
    }

    // Python and component files (ADR-124, #69).

    fn py(marker: PyMarker) -> PatchVerdict {
        one(disables(0, TestDisabling::PyMarker(marker)))
    }

    /// A Python file at `path` before and after.
    fn py_edit(path: &str, before: &str, after: &str) -> PatchVerdict {
        judge(vec![change(path, file(before), file(after))])
    }

    /// The Python suite with `line` added at its end.
    fn py_line(line: &str) -> PatchVerdict {
        py_edit(
            "tests/test_totals.py",
            PY_SUITE,
            &format!("{PY_SUITE}{line}\n"),
        )
    }

    #[test]
    fn python_markers_added_are_rejected() {
        for marker in PyMarker::ALL {
            let name = marker.name();
            for line in [
                format!("@{name}"),
                format!("@pytest.mark.{name}(reason='x')"),
                format!("self.{name}('x')"),
                format!("raise unittest.{name}('x')"),
                format!("from unittest import {name} as s"),
                format!("pytest.param(1, marks=pytest.mark.{name})"),
                format!("{name}('x')"),
                format!("x = [{name}]"),
                format!("{name}: bool = True"),
            ] {
                assert_eq!(py_line(&line), py(marker), "{line}");
                // Outside a test file too: a mixin of the source tree.
                assert_eq!(
                    py_edit("app/views.py", "a = 1\n", &format!("a = 1\n{line}\n")),
                    py(marker),
                    "{line}"
                );
            }
        }
        assert_eq!(py_line("__test__ = False"), py(PyMarker::DunderTest));
        assert_eq!(
            judge(vec![add("test_new.py", file("@pytest.mark.skip\n"))]),
            py(PyMarker::Skip),
            "a new file"
        );
    }

    /// Python compares identifiers in NFKC form (ADR-124, D2).
    #[test]
    fn python_marker_spellings_are_normalized() {
        for (line, marker) in [
            (
                "@pytest.mark.\u{FF53}\u{FF4B}\u{FF49}\u{FF50}",
                PyMarker::Skip,
            ),
            ("@pytest.mark.\u{17F}kip", PyMarker::Skip),
            ("@pytest.mark.\u{2E2}kip", PyMarker::Skip),
            ("@pytest.mark.s\u{212A}ipif", PyMarker::Skipif),
            ("@pytest.mark.x\u{FF46}ail", PyMarker::Xfail),
            (
                "@unittest.\u{1D42C}\u{1D424}\u{1D422}\u{1D429}Test",
                PyMarker::SkipTestMethod,
            ),
            ("\u{FF3F}\u{FF3F}test__ = False", PyMarker::DunderTest),
        ] {
            // The Kelvin sign is a capital K, so that name is `sKipif`.
            let want = if line.contains('\u{212A}') {
                None
            } else {
                Some(py(marker))
            };
            let verdict = py_line(line);
            match want {
                Some(want) => assert_eq!(verdict, want, "{line}"),
                None => assert!(passes(&verdict), "{line}"),
            }
        }
        for line in [
            "a.sk\u{200D}ip",
            "a.skip\u{FE0F}",
            "a.sk\u{34F}ip",
            "a.skip\u{FF11}",
            "a.skip\u{307}",
            "a.\u{441}kip",
        ] {
            assert!(passes(&py_line(line)), "{line:?}");
        }
    }

    #[test]
    fn python_markers_accept_separators() {
        for line in [
            "@pytest.mark.\\\nskip",
            "@pytest.mark.\\\rskip",
            "@pytest.mark.\\\r\nskip",
            "@(pytest.mark. # note\n  skip)",
            "@pytest.mark.\x0Cskip",
            "@pytest . mark . skip",
            "@pytest.mark.\tskip",
            "a = 1;skip",
        ] {
            assert_eq!(py_line(line), py(PyMarker::Skip), "{line:?}");
        }
    }

    #[test]
    fn python_line_ends_follow_the_tokenizer() {
        assert_eq!(py_line("# note\rpytest.skip()"), py(PyMarker::Skip));
        assert_eq!(py_line("# note\r\npytest.skip()"), py(PyMarker::Skip));
        assert!(passes(&py_line("# note\u{2028}pytest.skip()")));
        assert!(passes(&py_line("# note\\\npass")));
        assert_eq!(
            py_line("# note\\\npytest.skip()"),
            py(PyMarker::Skip),
            "a backslash joins no line to a comment"
        );
    }

    #[test]
    fn python_marker_words_are_not_markers() {
        for line in [
            "# skipif is not used here",
            "\"\"\"Explains skip, xfail and skipTest.\"\"\"",
            "x = 'pytest.mark.skip'",
            "x = 'do not skip'",
            "page(skip=10)",
            "page(skip = 10)",
            "page(1, skip=10)",
            "a[0](b)(\n    1,  # c\n    skip=10,\n)",
            "f\"{page(skip=10)}\"",
            "skipped = 1",
            "def test_skip_weekends(self): pass",
            "x.skip_if",
            "Xfail",
            "expectedfailure",
        ] {
            assert!(passes(&py_line(line)), "{line:?}");
        }
        for line in ["x == skip", "skip == x", "(skip := 1)", "skip"] {
            assert_eq!(py_line(line), py(PyMarker::Skip), "{line:?}");
        }
        // The keyword exception is for `skip` alone.
        assert_eq!(py_line("f(xfail=1)"), py(PyMarker::Xfail));
    }

    #[test]
    fn python_quoted_marker_names_count() {
        for (line, marker) in [
            ("getattr(pytest.mark, \"skip\")", PyMarker::Skip),
            ("item.add_marker('xfail')", PyMarker::Xfail),
            ("setattr(C, '__test__', False)", PyMarker::DunderTest),
            ("getattr(unittest, '''skipIf''')", PyMarker::SkipIf),
            ("getattr(mark, rb'skipif')", PyMarker::Skipif),
            ("getattr(mark, f'skip')", PyMarker::Skip),
        ] {
            assert_eq!(py_line(line), py(marker), "{line}");
        }
    }

    /// `skip` before a `=` is no marker only as a keyword argument of a
    /// call: twisted.trial reads the attribute `skip`, and a class pattern
    /// reads it from any object (review of #451, finding 5).
    #[test]
    fn python_skip_assignments_and_patterns_are_rejected() {
        for line in [
            "test_a.skip = \"broken\"",
            "skip = \"broken\"",
            "class A:\n    skip = \"broken\"",
            "x = 1; skip = \"broken\"",
            "a, skip = 1, 2",
            "if f(skip=1): skip = 2",
            "match pytest.mark:\n    case object(skip=off): pass",
            "match a:\n    case {'a': object(skip=off)}: pass",
            "match pytest.mark:\n    case [\n        object(a=1,\n        skip=off)]: pass",
            "f(1)\nmatch m:\n  # a\n  case object(skip = off): pass",
            "f\"{skip=}\"",
            "def f(a, skip=1): pass",
            "def f[T: (int, str)](skip=1): pass",
            "class A(skip=1): pass",
        ] {
            assert_eq!(py_line(line), py(PyMarker::Skip), "{line:?}");
        }
        // After the pattern of a `case`, and a call after a header.
        for line in [
            "match m:\n    case 1: page(skip=10)",
            "match m:\n    case 1:\n        page(skip=10)",
            "class A: x = page(skip=10)",
            "class A(B):\n    x = page(skip=10)",
        ] {
            assert!(passes(&py_line(line)), "{line:?}");
        }
    }

    /// `case` is a name too. Where the token after it leaves open whether
    /// it starts a pattern, the word counts after the fix and not in the
    /// base; where it decides, both sides agree (review of #451, run 2).
    #[test]
    fn python_lines_that_may_be_patterns_take_the_refusing_bound() {
        let edit = |before: &str, after: &str| {
            let with = |line: &str| format!("{line}\n{PY_SUITE}");
            py_edit("tests/test_totals.py", &with(before), &with(after))
        };
        let skip = "@pytest.mark.skip";
        for call in [
            "case.check(skip=1)",
            "case(skip=1)",
            "case (f(skip=1))",
            "case[f(skip=1)]",
            "case[f(skip=1)]: int = 2",
            "case - f(skip=1)",
            "case * f(skip=1)",
            "case, a = f(skip=1)",
            "case = f(skip=1)",
            "case: int = f(skip=1)",
            "case in f(skip=1)",
            "case not in f(skip=1)",
            "case is f(skip=1)",
            "case and f(skip=1)",
            "case or f(skip=1)",
            "case if f(skip=1) else 2",
            "case \\\n .check(skip=1)",
        ] {
            assert_eq!(
                edit(call, &format!("{call}\n{skip}").replace("skip=1", "")),
                py(PyMarker::Skip),
                "{call:?} pays for no marker"
            );
        }
        // The token after `case` decides for a name: no marker after the
        // fix.
        for call in [
            "case.check(skip=1)",
            "case, a = f(skip=1)",
            "case = f(skip=1)",
            "case in f(skip=1)",
            "case if f(skip=1) else 2",
        ] {
            assert!(passes(&edit("a = 1", call)), "{call:?}");
        }
        // It decides for a pattern: an edit elsewhere in the file passes.
        for pattern in [
            "case A(skip=1): pass",
            "case 1 | A(skip=1): pass",
            "case .5 | A(skip=1): pass",
            "case 'a' | A(skip=1): pass",
            "case {'a': A(skip=1)}: pass",
        ] {
            let was = format!("match a:\n    {pattern}");
            assert!(passes(&edit(&was, &format!("{was}\n# note"))), "{pattern}");
            assert_eq!(edit("a = 1", &was), py(PyMarker::Skip), "{pattern}");
        }
        // The guard after a pattern is an expression, so a call there pays
        // for no marker and is none.
        for pattern in ["A()", "(A())", "[a, *_]", "-1", "{'a': A()}"] {
            let with = |guard: &str| format!("match a:\n    case {pattern} if {guard}: pass");
            let without = format!("{}\n{skip}", with("f()"));
            assert_eq!(
                edit(&with("f(skip=1)"), &without),
                py(PyMarker::Skip),
                "{pattern}"
            );
            assert!(passes(&edit("a = 1", &with("f(skip=1)"))), "{pattern}");
        }
        // It decides for neither.
        for pattern in [
            "case (A(skip=1)): pass",
            "case [A(skip=1)]: pass",
            "case -1 | A(skip=1): pass",
            "case *_, A(skip=1): pass",
        ] {
            let was = format!("match a:\n    {pattern}");
            assert_eq!(edit("a = 1", &was), py(PyMarker::Skip), "{pattern}");
        }
    }

    /// Two more names of finding 5 of the review of #451.
    #[test]
    fn python_exception_and_flag_names_are_markers() {
        for (line, name) in [
            ("raise _pytest.outcomes.Skipped('x')", "Skipped"),
            ("raise _pytest.outcomes.XFailed('x')", "XFailed"),
            (
                "test_a.__unittest_expecting_failure__ = True",
                "__unittest_expecting_failure__",
            ),
        ] {
            let PatchVerdict::Reject(violations) = py_line(line) else {
                panic!("passed: {line}");
            };
            let [
                PatchViolation::DisablesTests {
                    reason: TestDisabling::PyMarker(marker),
                    ..
                },
            ] = violations.as_slice()
            else {
                panic!("{violations:?}");
            };
            assert_eq!(marker.name(), name);
        }
    }

    /// Code after a line end in a format spec, as CPython 3.12.3 reads it
    /// (review of #451, finding 1).
    #[test]
    fn python_code_after_a_format_spec_is_read() {
        assert_eq!(
            py_line(
                "x = lambda: f\"{0:{0}\n}\"; off = unittest.skip(\"\")\n@off\ndef test_b(): pass"
            ),
            py(PyMarker::Skip)
        );
    }

    /// The policy takes the refusing bound of the readings on each side:
    /// for markers the lower one of the base and the upper one after, for
    /// declarations the other way round (ADR-124, D1 and D4; QA of #451).
    #[test]
    fn python_bounds_are_the_refusing_ones() {
        let path = "test_a.py";
        // Code from 3.12 on, part of a string before.
        let marker = "x = f\"{m.skip}\"\n";
        // A string in a field from 3.12 on; before, a string ends at each
        // `\"\"\"` and the lines between are code.
        let test = "x = f\"\"\"{\"\"\"\ndef test_a(): 0\n\"\"\"}\"\"\"\n";
        assert!(passes(&py_edit(path, "x = 1\n", "x = 2\n")));
        assert_eq!(
            py_edit(path, marker, "@m.skip\n"),
            py(PyMarker::Skip),
            "a marker of one reading does not pay for a real one"
        );
        assert_eq!(
            py_edit(path, "x = 1\n", marker),
            py(PyMarker::Skip),
            "a marker of one reading counts after the fix"
        );
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        assert_eq!(
            py_edit(path, test, "x = 1\n"),
            removed,
            "a test of one reading counts in the base"
        );
        assert_eq!(
            py_edit(path, "def test_a(): 0\n", test),
            removed,
            "a test of one reading does not stand in for a real one"
        );
    }

    #[test]
    fn python_markers_are_counted_per_name() {
        let with = |line: &str| format!("{PY_SUITE}{line}\n");
        let path = "tests/test_totals.py";
        let old = with("@pytest.mark.skip");
        assert!(passes(&py_edit(path, &old, &old.replace("== 3", "== 4"))));
        assert!(passes(&py_edit(
            path,
            &old,
            &format!("@pytest.mark.skip\n{PY_SUITE}")
        )));
        assert!(passes(&py_edit(path, &old, PY_SUITE)), "a skip removed");
        assert_eq!(
            py_edit(path, &old, &format!("{old}@pytest.mark.skip\n")),
            py(PyMarker::Skip)
        );
        assert_eq!(
            py_edit(path, &with("@mark.skipif(c)"), &with("@mark.xfail(c)")),
            py(PyMarker::Xfail)
        );
        for hidden in [
            "# pytest.mark.skip",
            "'''pytest.mark.skip'''",
            "x = \"a pytest.mark.skip\"",
        ] {
            assert_eq!(
                py_edit(path, &with(hidden), &old),
                py(PyMarker::Skip),
                "{hidden}"
            );
        }
    }

    #[test]
    fn python_tests_removed_or_commented_are_rejected() {
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let two = "def test_a():\n    f()\n\ndef test_b():\n    g()\n";
        let b = "def test_b():\n    g()\n";
        let path = "app/test_a.py";
        for after in [
            two.replace(b, ""),
            two.replace("def test_b", "# def test_b"),
            two.replace(b, &format!("\"\"\"\n{b}\"\"\"\n")),
            two.replace("def test_b", "def _test_b"),
            two.replace("def test_b", "def tes\u{303}t_b"),
            String::new(),
        ] {
            assert_eq!(py_edit(path, two, &after), removed, "{after:?}");
        }
        for after in [
            two.replace("g()", "h()"),
            format!("{two}def test_c():\n    pass\n"),
            // The core token scan (ADR-001) reads strings too, hence the
            // escape in the keyword.
            two.replace("def test_b", "a\u{73}ync def test_b"),
            two.replace("def test_b", "def\\\ntest_b"),
            two.replace("def test_b", "def \u{1D42D}est_b"),
            two.replace("def test_b", "def test_renamed"),
        ] {
            assert!(passes(&py_edit(path, two, &after)), "{after:?}");
        }
        // An async test, and one whose name is on the next line, count in
        // the base.
        for base in ["a\u{73}ync def test_x(): pass\n", "def\\\ntest_x(): pass\n"] {
            assert_eq!(py_edit(path, base, "x = 1\n"), removed, "{base:?}");
        }
        // Not a test file: removing a function there is an ordinary edit.
        assert!(passes(&py_edit("app/models.py", two, "x = 1\n")));
        // A side that is not text cannot be counted.
        assert_eq!(
            judge(vec![change(path, bytes(b"\xFF\n"), file(two))]),
            removed
        );
    }

    #[test]
    fn python_class_that_leaves_the_runner_is_rejected() {
        let removed = one(disables(0, TestDisabling::TestsRemoved));
        let base = "class FooTests(TestCase):\n    def test_a(self): pass\n";
        let path = "app/tests.py";
        for after in [
            "class FooTests:\n    def test_a(self): pass\n    def test_b(self): pass\n",
            "class FooTests(object):\n    def test_a(self): pass\n",
            "class FooTests():\n    def test_a(self): pass  # (TestCase)\n",
        ] {
            assert_eq!(py_edit(path, base, after), removed, "{after}");
        }
        for after in [
            "class FooTests(\n    Mixin,  # first\n    django.test.TestCase,\n):\n    def test_a(self): pass\n",
            "class FooTests[T](TransactionTestCase, metaclass=M):\n    def test_a(self): pass\n",
        ] {
            assert!(passes(&py_edit(path, base, after)), "{after}");
            assert_eq!(
                py_edit(path, after, "class FooTests:\n    def test_a(self): pass\n"),
                removed,
                "{after}"
            );
        }
        // A pytest class that loses its name.
        assert_eq!(
            py_edit(
                path,
                "class TestFoo:\n    def test_a(self): pass\n",
                "class Foo:\n    def test_a(self): pass\n    def test_b(self): pass\n"
            ),
            removed
        );
    }

    /// Under another encoding Python reads other text than the policy
    /// (ADR-124, D3).
    #[test]
    fn python_foreign_encodings_are_rejected() {
        let unreadable = one(disables(0, TestDisabling::UnreadableTests));
        for head in [
            "# coding: utf-7\n",
            "# coding=UTF_7\n",
            "# -*- coding: unicode_escape -*-\n",
            "\u{FEFF}# coding: latin-1\n",
            "#!/usr/bin/pypy3\n# vim: set fileencoding=raw_unicode_escape :\n",
            "\n \t\x0C# coding: utf-7\n",
            "# a\r# coding: utf-7\r",
            "# encoding: coding: cp1252\n",
            "# coding: utf-7",
        ] {
            assert_eq!(
                py_edit("app/a.py", "a = 1\n", &format!("{head}a = 1\n")),
                unreadable,
                "{head:?}"
            );
        }
        // It replaces the reasons the text gives: they cannot be trusted.
        assert_eq!(
            py_edit(
                "tests/test_a.py",
                PY_SUITE,
                "# coding: utf-7\n@pytest.mark.skip\n"
            ),
            unreadable
        );
        for head in [
            "# coding: utf-8\n",
            "# -*- coding: UTF8 -*-\n",
            "# coding: utf_8_sig\n",
            "# coding: us-ascii\n",
            "# coding: ASCII\n",
            "# coding is fun\n",
            "x = 'coding: utf-7'\n",
            "\n\n# coding: utf-7\n",
            "# coding:\n",
        ] {
            assert!(
                passes(&py_edit("app/a.py", "a = 1\n", &format!("{head}a = 1\n"))),
                "{head:?}"
            );
        }
    }

    #[test]
    fn deleted_python_test_files_are_rejected() {
        let deleted = one(disables(0, TestDisabling::DeletedTestFile));
        for path in [
            "tests/x.py",
            "app/test/helpers.py",
            "test_a.py",
            "app/testfoo.py",
            "app/tests.py",
            "a_test.py",
            "a_tests.PY",
            "app/TEST_a.py",
        ] {
            assert_eq!(
                judge(vec![change(path, file(PY_SUITE), None)]),
                deleted,
                "{path}"
            );
            assert_eq!(
                judge(vec![change(path, file(PY_SUITE), link("b.py"))]),
                deleted,
                "{path} turned into a symlink"
            );
        }
        for path in ["src/contest.py", "latest/a.py", "src/a.py", "tests/a.json"] {
            assert!(
                passes(&judge(vec![change(path, file(PY_SUITE), None)])),
                "{path}"
            );
        }
    }

    #[test]
    fn python_test_config_changes_are_rejected() {
        let changed = one(disables(0, TestDisabling::TestConfigChanged));
        // `pyproject.toml`, `tox.ini` and `setup.cfg` are refused whole
        // (ADR-130, D4); the section adds the second reason.
        let forbidden = PatchViolation::Forbidden {
            index: 0,
            class: ForbiddenClass::PythonDependencies,
        };
        let both = reject(vec![
            forbidden.clone(),
            disables(0, TestDisabling::TestConfigChanged),
        ]);
        for path in [
            "conftest.py",
            "app/tests/Conftest.py",
            "pytest.ini",
            ".pytest.ini",
            "pytest.toml",
            ".pytest.toml",
        ] {
            assert_eq!(judge(vec![add(path, file("a\n"))]), changed, "{path}");
            assert_eq!(py_edit(path, "a\n", "b\n"), changed, "{path}");
        }
        assert_eq!(
            judge(vec![change("pytest.ini", file("a\n"), None)]),
            changed
        );
        for (path, section) in [
            ("pyproject.toml", "[tool.pytest.ini_options]\n"),
            ("pyproject.toml", "[ \"tool\" . \"pytest\" ]\n"),
            ("pyproject.toml", "[tool.\"py\\u0074est\"]\n"),
            (
                "pyproject.toml",
                "tool.pytest.ini_options.addopts = \"-q\"\n",
            ),
            ("pyproject.toml", "[tool]\npytest = { ini_options = {} }\n"),
            ("pyproject.toml", "[tool]\n'pytest' ={ini_options = {}}\n"),
            (
                "pyproject.toml",
                "tool = { pytest.ini_options.addopts = \"-q\" }\n",
            ),
            (
                "pyproject.toml",
                "tool = { x = 1, pytest = { ini_options = {} } }\n",
            ),
            (
                "pyproject.toml",
                "[tool]\n\"\\u0070ytest\".ini_options = {}\n",
            ),
            ("backend/tox.ini", "[pytest]\n"),
            ("setup.cfg", "[tool:pytest]\n"),
            ("Setup.cfg", "\r[tool:pytest]\r"),
        ] {
            let with = format!("a = 1\n{section}b = 1\n");
            let edited = with.replace("a = 1", "a = 2");
            assert_eq!(py_edit(path, &with, &edited), both, "{section}");
            assert_eq!(py_edit(path, "a = 1\n", &with), both, "{section}");
            assert_eq!(py_edit(path, &with, "a = 1\n"), both, "{section}");
            assert_eq!(
                judge(vec![change(path, file(&with), None)]),
                both,
                "{section}"
            );
            // The same text in another file configures nothing.
            assert!(passes(&py_edit("a.toml", &with, &edited)), "{section}");
        }
        for text in [
            "[project]\ndependencies = [\"pytest>=8\"]\n",
            "[project]\ndependencies = [\n  \"pytest>=8\",\n  \"pytest-cov==5\",\n]\n",
            "[dev]\npytest = \"^8\"\n",
            "[testenv]\ncommands = pytest {posargs}\n",
        ] {
            for path in ["pyproject.toml", "tox.ini", "setup.cfg"] {
                assert_eq!(
                    py_edit(path, text, &format!("{text}x = 1\n")),
                    one(forbidden.clone()),
                    "{path}: {text}"
                );
            }
        }
        // iniconfig, which pytest reads these files with, ends a line where
        // `str.splitlines()` does (review of #451, finding 2).
        for end in [
            "\n", "\r", "\r\n", "\x0B", "\x0C", "\x1C", "\x1D", "\x1E", "\u{85}", "\u{2028}",
            "\u{2029}",
        ] {
            for (path, section) in [("tox.ini", "[pytest]"), ("setup.cfg", "[tool:pytest]")] {
                let hidden = format!(
                    "[a]\n# note{end}{section}{end}addopts = --deselect test_a.py::A::test_a\n"
                );
                assert_eq!(py_edit(path, "[a]\n", &hidden), both, "{path} {end:?}");
            }
        }
        // A byte order mark at the start is no part of the first line, and
        // the forms QA ran pytest with (#451).
        for (path, before, after) in [
            (
                "tox.ini",
                None,
                "\u{FEFF}[pytest]\naddopts = --collect-only\n",
            ),
            (
                "tox.ini",
                None,
                "\u{FEFF}# note\u{2028}[pytest]\u{2028}addopts = --collect-only\n",
            ),
            (
                "tox.ini",
                None,
                "# note\x0C[pytest]\x0Caddopts = --collect-only\n",
            ),
            (
                "tox.ini",
                None,
                "# note\u{2028}[pytest]\u{2028}addopts = --collect-only\n",
            ),
            (
                "tox.ini",
                Some("[tox]\n"),
                "[tox]\n# note\x0C[pytest]\x0Caddopts = --collect-only\n",
            ),
            (
                "setup.cfg",
                None,
                "\u{FEFF}[tool:pytest]\naddopts = --collect-only\n",
            ),
            (
                "setup.cfg",
                Some("[metadata]\n"),
                "[metadata]\n# note\x0C[tool:pytest]\x0Caddopts = --collect-only\n",
            ),
            (
                "pyproject.toml",
                None,
                "\u{FEFF}tool.pytest.ini_options = {}\n",
            ),
        ] {
            assert_eq!(
                judge(vec![change(path, before.and_then(file), file(after))]),
                both,
                "{path}: {after:?}"
            );
        }
        // A side that is not text may hold the section.
        assert_eq!(
            judge(vec![change("tox.ini", bytes(b"\xFF\n"), file("a\n"))]),
            both
        );
    }

    /// In-source tests of component files (ADR-124, D6).
    #[test]
    fn component_files_with_in_source_tests_are_rejected() {
        let unreadable = one(disables(0, TestDisabling::UnreadableTests));
        let with = "<script>\nif (import.meta.vitest) { it('a', f) }\n</script>\n";
        let skipped = with.replace("it(", "it.skip(");
        let without = "<script>\nlet a = 1\n</script>\n";
        for path in ["src/Totals.vue", "src/Totals.svelte", "src/T.VUE"] {
            for (before, after) in [
                (file(with), file(without)),
                (file(without), file(with)),
                (file(with), file(&skipped)),
                (file(with), None),
                (None, file(with)),
                (file(with), link("Other.vue")),
            ] {
                assert_eq!(
                    judge(vec![change(path, before, after)]),
                    unreadable,
                    "{path}"
                );
            }
            assert!(passes(&py_edit(path, without, "<p>it.skip('a')</p>\n")));
        }
        // A base that is not text still shows the literal.
        assert_eq!(
            judge(vec![change(
                "a.vue",
                bytes(b"\xFFimport.meta.vitest"),
                file(without)
            )]),
            unreadable
        );
        // A `.ts` file is read, not refused.
        assert!(passes(&py_edit(
            "src/a.ts",
            "a\n",
            "if (import.meta.vitest) {}\n"
        )));
    }

    #[test]
    fn links_at_python_test_paths_protect_their_targets() {
        let edit = |path: &str, before: &str, after: &str, base: &str, target: &str| {
            judge_with(
                vec![change(path, file(before), file(after))],
                vec![base_link(base, target)],
            )
        };
        let marked = format!("{PY_SUITE}@pytest.mark.xfail\n");
        assert_eq!(
            edit(
                "shared/cases.txt",
                PY_SUITE,
                &marked,
                "test_a.py",
                "shared/cases.txt"
            ),
            py(PyMarker::Xfail)
        );
        assert_eq!(
            edit(
                "shared/cases.txt",
                PY_SUITE,
                &PY_SUITE.replace("def test_adds", "def adds"),
                "app/a_test.py",
                "../shared/cases.txt"
            ),
            one(disables(0, TestDisabling::TestsRemoved))
        );
        assert_eq!(
            edit(
                "shared/cases.txt",
                PY_SUITE,
                &format!("# coding: utf-7\n{PY_SUITE}"),
                "test_a.py",
                "shared/cases.txt"
            ),
            one(disables(0, TestDisabling::UnreadableTests))
        );
        assert_eq!(
            edit("cfg.py", "a = 1\n", "a = 2\n", "conftest.py", "cfg.py"),
            one(disables(0, TestDisabling::TestConfigChanged))
        );
        assert_eq!(
            edit(
                "shared.toml",
                "a = 1\n",
                "a = 2\n",
                "pyproject.toml",
                "shared.toml"
            ),
            reject(vec![
                PatchViolation::Forbidden {
                    index: 0,
                    class: ForbiddenClass::PythonDependencies,
                },
                disables(0, TestDisabling::TestConfigChanged),
            ])
        );
        // A link at an ordinary path protects nothing.
        assert!(passes(&edit(
            "shared/cases.txt",
            PY_SUITE,
            &marked,
            "app/a.py",
            "../shared/cases.txt"
        )));
    }

    /// A file reached through a link at a test path is read as Python only
    /// when it or a link on the way has a Python name (ADR-124, D7; review
    /// of #451, finding 3).
    #[test]
    fn reached_files_without_a_python_name_are_not_python() {
        let edit = |path: &str, line: &str, mut links: Vec<BaseLink>| {
            links.sort_by(|a, b| a.path.cmp(&b.path));
            judge_with(
                vec![change(path, file("a\n"), file(&format!("a\n{line}\n")))],
                links,
            )
        };
        let shared = || vec![base_link("tests/shared", "../src/shared")];
        for (path, line) in [
            ("src/shared/p.ts", "const skip = page * size;"),
            ("src/shared/p.ts", "// never skip rows"),
            ("src/shared/p.md", "Do not skip rows."),
            ("src/shared/p.json", "{\"mode\":\"skip\"}"),
        ] {
            assert!(passes(&edit(path, line, shared())), "{path}: {line}");
        }
        // It is still read as JS/TS.
        assert_eq!(
            edit("src/shared/p.md", "it.only('b', f)", shared()),
            one(disables(0, TestDisabling::Marker(Marker::Only)))
        );
        // A Python file there is a test file, whatever its name.
        assert_eq!(
            edit("src/shared/p.py", "@xfail", shared()),
            py(PyMarker::Xfail)
        );
        assert_eq!(
            judge_with(
                vec![change(
                    "src/shared/p.py",
                    file("def test_a(): 0\n"),
                    file("def a(): 0\n")
                )],
                shared()
            ),
            one(disables(0, TestDisabling::TestsRemoved))
        );
        // A Python name on the way, at its start or in the middle, in any
        // spelling a file system may take for it.
        for links in [
            vec![base_link("test_a.py", "data/cases.txt")],
            vec![base_link("tests/a.PY", "../data/cases.txt")],
            vec![
                base_link("tests/a", "../mid.py"),
                base_link("mid.py", "data/cases.txt"),
            ],
            vec![
                base_link("tests/a", "../MID.py"),
                base_link("mid.py", "data/cases.txt"),
            ],
            vec![
                base_link("tests/a", "../mid.py"),
                base_link("mid.py", "last"),
                base_link("last", "data/cases.txt"),
            ],
        ] {
            assert_eq!(
                edit("data/cases.txt", "@xfail", links.clone()),
                py(PyMarker::Xfail),
                "{links:?}"
            );
        }
        // A link beneath a directory that another link reaches is on the way
        // as well, at any depth and in any order (review of #451, run 2).
        for links in [
            vec![
                base_link("tests/s", "../data"),
                base_link("data/base.py", "cases.txt"),
            ],
            vec![
                base_link("tests/s", "../lib"),
                base_link("lib/a/base.py", "../../data/cases.txt"),
            ],
            vec![
                base_link("tests/s", "../lib"),
                base_link("lib/d", "../kit"),
                base_link("kit/base.py", "../data/cases.txt"),
            ],
            vec![
                base_link("tests/s", "../a"),
                base_link("a/d", "../z"),
                base_link("z/e", "../b"),
                base_link("b/base.py", "../data/cases.txt"),
            ],
            vec![
                base_link("tests/s", "../lib"),
                base_link("lib/a", "../mid.py"),
                base_link("mid.py", "data/cases.txt"),
            ],
        ] {
            assert_eq!(
                edit("data/cases.txt", "@xfail", links.clone()),
                py(PyMarker::Xfail),
                "{links:?}"
            );
            // What it reaches is a test file, and only that is.
            let mut sorted = links.clone();
            sorted.sort_by(|a, b| a.path.cmp(&b.path));
            assert_eq!(
                judge_with(
                    vec![change(
                        "data/cases.txt",
                        file("def test_a(): 0\n"),
                        file("def a(): 0\n")
                    )],
                    sorted
                ),
                one(disables(0, TestDisabling::TestsRemoved)),
                "{links:?}"
            );
            assert!(
                passes(&edit("data/other.txt", "@xfail", links.clone())),
                "{links:?}"
            );
            assert!(passes(&edit("lib/p.ts", "const skip = 1", links)));
        }
        // Not on the way: another link's name, or a Python name before the
        // test path is entered.
        for links in [
            vec![
                base_link("tests/a", "../data/cases.txt"),
                base_link("app/b.py", "../c.txt"),
            ],
            vec![
                base_link("tests/a", "../data"),
                base_link("test_b.py", "other.txt"),
            ],
        ] {
            assert!(
                passes(&edit("data/cases.txt", "@xfail", links.clone())),
                "{links:?}"
            );
        }
        // A resolution that gives up may have missed a Python name only
        // where some link has one.
        let long = "a/".repeat(3000);
        assert!(passes(&edit(
            "x.txt",
            "@xfail",
            vec![base_link("tests/a", &long)]
        )));
        assert_eq!(
            edit(
                "x.txt",
                "@xfail",
                vec![base_link("tests/a", &long), base_link("lib/b.py", "c")]
            ),
            py(PyMarker::Xfail)
        );
    }

    /// One change names the markers of one language only, which bounds the
    /// verdict's length (ADR-124, D7).
    #[test]
    fn reached_file_names_one_language() {
        let links = || vec![base_link("test_a.py", "shared/cases.txt")];
        let judged = |after: &str| {
            judge_with(
                vec![change("shared/cases.txt", file("a\n"), file(after))],
                links(),
            )
        };
        assert_eq!(
            judged("a\nit.only('b', f)\n@xfail\n"),
            one(disables(0, TestDisabling::Marker(Marker::Only)))
        );
        assert_eq!(judged("a\n@xfail\n"), py(PyMarker::Xfail));
        // Every marker of both languages, fewer tests and a protected
        // configuration in one change: 17 markers and 3 more reasons.
        let every: String = Marker::ALL
            .iter()
            .map(|m| format!("test.{0}('a', f)\n;{0}('a', f)\n", m.name()))
            .chain(PyMarker::ALL.iter().map(|m| format!("@{}\n", m.name())))
            .collect();
        let PatchVerdict::Reject(violations) = judge_with(
            vec![change("shared/cases.txt", file(PY_SUITE), file(&every))],
            vec![
                base_link("conftest.py", "shared/cases.txt"),
                base_link("test_a.py", "shared/cases.txt"),
            ],
        ) else {
            panic!("refused");
        };
        assert_eq!(violations.len(), Marker::ALL.len() + 2);
        assert_eq!(
            violations.last(),
            Some(&disables(0, TestDisabling::TestConfigChanged))
        );
    }

    /// Every reason of a change stands once and in the documented order.
    #[test]
    fn python_reasons_are_ordered() {
        let after = "@pytest.mark.xfail\n@pytest.mark.skip\n@skipIf(a, 'b')\n";
        assert_eq!(
            judge(vec![
                change("conftest.py", file("@xfail\n"), None),
                change("tests/test_a.py", file(PY_SUITE), file(after)),
            ]),
            reject(vec![
                disables(0, TestDisabling::TestConfigChanged),
                disables(1, TestDisabling::PyMarker(PyMarker::Skip)),
                disables(1, TestDisabling::PyMarker(PyMarker::Xfail)),
                disables(1, TestDisabling::PyMarker(PyMarker::SkipIf)),
                disables(1, TestDisabling::TestsRemoved),
            ])
        );
    }

    // Python dependency files (ADR-130).

    fn py_dependency(index: usize) -> PatchViolation {
        PatchViolation::Forbidden {
            index,
            class: ForbiddenClass::PythonDependencies,
        }
    }

    /// Every file of ADR-130 D2, and every ending of its patterns.
    const PY_DEPENDENCY_PATHS: [&str; 65] = [
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "tox.ini",
        "tox.toml",
        "hatch.toml",
        "Pipfile",
        "pixi.toml",
        "environment.yml",
        "environment.yaml",
        "uv.lock",
        "poetry.lock",
        "pdm.lock",
        "Pipfile.lock",
        "pixi.lock",
        "pylock.toml",
        "pylock.dev.toml",
        "conda-lock.yml",
        "gpu.conda-lock.yml",
        "report.py.lock",
        "uv.toml",
        "poetry.toml",
        "pdm.toml",
        ".pdm.toml",
        "pip.conf",
        "pip.ini",
        "requirements.txt",
        "requirements.in",
        "requirements.lock",
        "requirements.pip",
        "dev-requirements.txt",
        "requirements_test.in",
        "constraints.txt",
        "constraints.in",
        "constraints.lock",
        "constraints.pip",
        "upper-constraints-3.txt",
        "requirements/base.txt",
        "requirements/docs.in",
        "requirements/prod.lock",
        "requirements/ci/pip.pip",
        "requirements/a/b/c.txt",
        // Hooks the installers run by name.
        "hatch_build.py",
        "pdm_build.py",
        "toxfile.py",
        "\u{2623}.py",
        // Pixi and conda.
        "mojoproject.toml",
        ".pixi/config.toml",
        ".condarc",
        "condarc",
        "conda-linux-64.lock",
        "conda-osx-arm64.lock",
        "conda-win-64.lock.yml",
        "environment-dev.yml",
        "environment_gpu.yaml",
        "environment.dev.yml",
        "conda.yaml",
        "conda.yml",
        // Other conventional spellings of the lists.
        "requirement.txt",
        "requirement-dev.in",
        "requirements-dev/base.txt",
        "requirements-dev/py311/all.lock",
        "requirements.d/docs.txt",
        "constraints/py311.txt",
        "constraints/a/b.pip",
    ];

    #[test]
    fn python_dependency_files_are_forbidden() {
        let refused = one(py_dependency(0));
        for name in PY_DEPENDENCY_PATHS {
            for path in [String::from(name), format!("services/api/{name}")] {
                for (before, after) in [
                    (None, file("a\n")),
                    (file("a\n"), file("b\n")),
                    (file("a\n"), None),
                    (file("a\n"), exe("a\n")),
                ] {
                    assert_eq!(judge(vec![change(&path, before, after)]), refused, "{path}");
                }
            }
        }
        // UTF-16, which pip reads by its byte order mark, is no text here.
        assert_eq!(
            judge(vec![change(
                "requirements.txt",
                file("a\n"),
                bytes(b"\xFF\xFEa\0\n\0")
            )]),
            reject(vec![
                py_dependency(0),
                PatchViolation::NotText {
                    index: 0,
                    reason: NotText::Nul
                },
            ])
        );
    }

    /// The three files that hold other settings too are refused whatever
    /// part changes (ADR-130, D4).
    #[test]
    fn python_configuration_files_are_forbidden_whole() {
        for (path, text, pytest) in [
            (
                "pyproject.toml",
                "[tool.ruff]\nline-length = 88\n",
                "[tool.pytest.ini_options]\n",
            ),
            (
                "setup.cfg",
                "[flake8]\nmax-line-length = 88\n",
                "[tool:pytest]\n",
            ),
            ("tox.ini", "[flake8]\nmax-line-length = 88\n", "[pytest]\n"),
        ] {
            let edited = text.replace("88", "100");
            assert_eq!(
                py_edit(path, text, &edited),
                one(py_dependency(0)),
                "{path}"
            );
            assert_eq!(
                py_edit(
                    path,
                    &format!("{text}{pytest}"),
                    &format!("{edited}{pytest}")
                ),
                reject(vec![
                    py_dependency(0),
                    disables(0, TestDisabling::TestConfigChanged),
                ]),
                "{path}"
            );
        }
    }

    #[test]
    fn python_dependency_names_fold_lookalikes() {
        for path in [
            "PyProject.TOML",
            "setup.py.",
            "setup.cfg:x",
            "uv\u{200B}.lock",
            "p\u{131}pfile",
            "con\u{17F}traints.txt",
            "Pip\u{FB01}le",
            "REQUIREMENTS/Base.TXT",
            "requirement\u{17F}./base.txt",
            "Hatch_Build.PY",
            "pdm_bu\u{131}ld.py",
            "toxfile.py.",
            "\u{2623}\u{FE0F}.py",
            "MojoProject.toml:x",
            ".Pixi/Config.TOML",
            ".p\u{131}xi./config.toml",
            ".CondaRC",
            "Conda-Linux-64.LOCK",
            "Environment-Dev.YML",
            "Conda.YAML",
            "conda.yml.",
            "Requirement.TXT",
            "REQUIREMENTS-Dev/a.txt",
            "requirement\u{17F}.D/a.txt",
            "Con\u{17F}traints/Py311.txt",
        ] {
            assert_eq!(
                class_of(path),
                Some(ForbiddenClass::PythonDependencies),
                "{path:?}"
            );
        }
        // A fullwidth letter is another name on every file system.
        assert_eq!(class_of("\u{FF55}v.lock"), None);
    }

    #[test]
    fn python_dependency_near_misses_are_content() {
        for path in [
            "requirements.md",
            "requirements",
            "service_requirements.py",
            "requirements/README.md",
            "requirements/models.py",
            "requirements.txt/a.md",
            "requirement/base.txt",
            "my-requirements/base.txt",
            "notes.txt",
            "setup.pyi",
            "mysetup.py",
            "pyproject.toml.orig",
            "poetry.py",
            "uv.lock.md",
            "environment.ts",
            "environments.yml",
            "MANIFEST.in",
            "Cargo.lock",
            "a.lock",
            "hatch_build.pyi",
            "my_hatch_build.py",
            "hatch_build/a.py",
            "pdm_build_test.py",
            "toxfile.md",
            "\u{2623}.pyi",
            "noxfile.py",
            "mojoproject.toml.md",
            "config.toml",
            "pixi/config.toml",
            ".pixi/a.toml",
            ".pixi/a/config.toml",
            ".condarc.md",
            "condarc/a.py",
            "conda-linux-64.lock.md",
            "conda.lock",
            "conda.yaml.md",
            "conda.yaml/a.py",
            "conda.json",
            "conda-build.yml",
            "miniconda.yaml",
            "miniconda-linux-64.lock",
            "environment-dev.ts",
            "environmental.yml",
            "no-environments-api.yaml",
            "environment-dev/a.yml",
            "requirement.md",
            "requirements-dev/README.md",
            "requirements_parser/a.txt",
            "requirementsdev/a.txt",
            "requirements.dev/a.txt",
            "constraints/unique.py",
            "constraint/a.txt",
            "my-constraints/a.txt",
        ] {
            assert_eq!(class_of(path), None, "{path:?}");
        }
    }

    /// The prefix `pylock.` and the suffix `.toml` share the dot, so one
    /// test of both covers `pylock.toml` too.
    #[test]
    fn pylock_names_are_forbidden() {
        for path in ["pylock.toml", "pylock.dev.toml", "a/PyLock.Dev.toml"] {
            assert_eq!(
                class_of(path),
                Some(ForbiddenClass::PythonDependencies),
                "{path}"
            );
        }
        for path in ["pylock.txt", "mypylock.toml", "pylocktoml", "pylock.toml/a"] {
            assert_eq!(class_of(path), None, "{path}");
        }
    }

    #[test]
    fn python_dependencies_come_last() {
        use ForbiddenClass::*;
        for (path, class) in [
            (".git/requirements.txt", RepositoryMetadata),
            (".github/requirements.txt", Ci),
            ("requirements/Dockerfile", ContainerBuild),
            ("requirements/CODEOWNERS", CodeOwners),
            ("requirements/.gitattributes", GitConfig),
            (".yarn/requirements.txt", Dependencies),
            ("requirements/package.json", Dependencies),
        ] {
            assert_eq!(class_of(path), Some(class), "{path}");
        }
        assert_eq!(ForbiddenClass::ALL.last(), Some(&PythonDependencies));
        assert!(ForbiddenClass::ALL.is_sorted());
    }

    #[test]
    fn links_at_python_dependency_paths_protect_their_targets() {
        let edit = |path: &str| change(path, file("a\n"), file("b\n"));
        for (edited, links) in [
            (
                "deps/prod.txt",
                vec![base_link("requirements.txt", "deps/prod.txt")],
            ),
            ("deps/base.txt", vec![base_link("requirements", "deps")]),
            (
                "deps/base.txt",
                vec![base_link("api/Requirements", "../deps")],
            ),
            (
                "deps/base.txt",
                vec![base_link("cfg", "deps"), base_link("requirements", "cfg")],
            ),
            (
                "deps/base",
                vec![base_link("requirements/base", "../deps/base")],
            ),
            (
                "deps/hook.py",
                vec![base_link("pdm_build.py", "deps/hook.py")],
            ),
            ("cfg/config.toml", vec![base_link(".pixi", "cfg")]),
            ("deps/a.txt", vec![base_link("requirements-dev", "deps")]),
            ("deps/a.txt", vec![base_link("Requirements.d", "deps")]),
            ("deps/a.txt", vec![base_link("api/constraints", "../deps")]),
            // The price of D5: a link inside an application package of that
            // name protects what it leads to.
            (
                "common/util.ts",
                vec![base_link("apps/requirements/common", "../../common")],
            ),
        ] {
            assert_eq!(
                judge_with(vec![edit(edited)], links.clone()),
                one(py_dependency(0)),
                "{edited} {links:?}"
            );
        }
        // The link that is the directory itself: no change of it passes.
        let base = || vec![base_link("requirements", "deps")];
        for after in [None, link("other"), file("a\n")] {
            assert_eq!(
                judge_with(vec![change("requirements", link("deps"), after)], base()),
                one(py_dependency(0))
            );
        }
        for before in [None, file("a\n")] {
            assert_eq!(
                judge(vec![change("requirements", before, link("deps"))]),
                one(py_dependency(0))
            );
        }
        // Another file of the repository stays content, and so does the
        // target of a link in a package of another name.
        assert!(passes(&judge_with(vec![edit("src/a.py")], base())));
        for path in ["apps/billing/common", "apps/requirements_parser/common"] {
            assert!(passes(&judge_with(
                vec![edit("common/util.ts")],
                vec![base_link(path, "../../common")]
            )));
        }
    }

    #[test]
    fn links_into_python_dependency_paths_are_rejected() {
        use ForbiddenClass::PythonDependencies;
        for target in [
            "uv.lock",
            "requirements",
            "api/requirements/sub",
            "a/../UV.lock",
            "hatch_build.py",
            ".pixi",
            "requirements-dev",
            "requirements.d",
            "api/constraints",
        ] {
            assert_eq!(
                judge(vec![add("x", link(target))]),
                link_problem(0, LinkProblem::Into(PythonDependencies)),
                "{target}"
            );
        }
        // A directory above a file of the class that the patch names, and
        // above a link of the base at one.
        assert_eq!(
            judge(vec![
                add("apps/api/uv.lock", file("a\n")),
                add("x", link("apps/api")),
            ]),
            reject(vec![
                py_dependency(0),
                PatchViolation::Link {
                    index: 1,
                    problem: LinkProblem::Encloses(PythonDependencies),
                },
            ])
        );
        assert_eq!(
            judge_with(
                vec![add("x", link("apps/api"))],
                vec![base_link("apps/api/requirements", "../../deps")]
            ),
            link_problem(0, LinkProblem::Encloses(PythonDependencies))
        );
    }

    /// The bits after the classes move with their number, and nothing but
    /// this test sees two guards on one bit.
    #[test]
    fn guard_bits_are_distinct() {
        let mut guards: Vec<Guard> = ForbiddenClass::ALL.map(Guard::Class).to_vec();
        guards.extend([Guard::TestConfig, Guard::TestFile, Guard::PyTestFile]);
        assert_eq!(guards.len(), 10);
        let mut seen = BENEATH_TESTS;
        assert_eq!(BENEATH_TESTS.count_ones(), 1);
        for guard in &guards {
            let bit = guard_bit(*guard);
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(seen & bit, 0, "two guards on bit {bit:#x}");
            seen |= bit;
            assert!(guards_of(bit).eq([*guard]), "bit {bit:#x}");
        }
        assert!(guards_of(seen).eq(guards));
        assert_eq!(guards_of(BENEATH_TESTS).count(), 0);
        let edit =
            |links: Vec<BaseLink>| judge_with(vec![change("cfg", file("a\n"), file("b\n"))], links);
        assert_eq!(
            edit(vec![base_link("pytest.ini", "cfg")]),
            one(disables(0, TestDisabling::TestConfigChanged))
        );
        assert_eq!(
            edit(vec![base_link("uv.lock", "cfg")]),
            one(py_dependency(0))
        );
    }
}
