//! What the adapter writes on GitHub (ADR-014, D8): the pull request's
//! title and body, the questions comment and the commit message.
//!
//! **The inert rule.** Outside code blocks there is only text this module
//! generates from validated values: numbers, SHAs in URLs, enum labels,
//! and keys and ids in a narrow character set, in inline code. Agent and
//! reporter text (the analysis, the test, citation paths and quotes, the
//! questions) goes into indented code blocks, where GitHub's Markdown
//! creates no mention, no issue reference, no closing keyword and no
//! markup. Before it is indented, [`escape`] shows every C0 and C1 control
//! character except LF and TAB, U+2028, U+2029 and every
//! `Default_Ignorable_Code_Point` as `\u{XXXX}`, so a lone CR cannot end
//! a line inside the block and invisible text cannot hide.
//!
//! **No references in free text.** A code block is inert only where GitHub
//! renders Markdown. The title is plain text, and a squash or merge commit
//! can carry the title and the body verbatim into the default branch,
//! where GitHub reads closing keywords and references as plain text. So
//! every piece of free text (the title, every code block, and the keys and
//! ids shown) also goes through [`neutralize`]: `#` and `@` become the
//! visible fullwidth `＃` and `＠`, the dot of `github.com` becomes U+2024
//! and the hyphen of `GH-<digit>` becomes U+2011, so no `#N`,
//! `owner/repo#N`, `GH-N`, issue or pull URL, `@user` or `@org/team` can
//! form, and a closing keyword without a reference closes nothing. The one
//! reference the adapter writes is the generated `Fixes #N` line.
//!
//! Every code block follows a blank line and is followed by one, and no
//! list item is ever open before one: an indented line after a list item
//! continues the item instead of starting a code block.
//!
//! **Caps.** A body or comment is at most [`MAX_BODY`] bytes: bytes are at
//! least as many as UTF-16 units and as scalar values, so it stays under
//! GitHub's 65,536-character limit however GitHub counts. The fixed parts
//! take at most [`MAX_FIXED`] bytes; the rest is shared by
//! [`water_fill`], and a cut block ends with a generated marker.

use std::num::NonZeroU32;

use boneli_app::{BaselineScope, PullRequest};
use boneli_domain::values::is_default_ignorable;
use boneli_domain::{
    BudgetDimension, CheckStatus, CodeCheckFailure, CodeCheckStatus, NotConfiguredReason, RunId,
    SwitchBasis, TestStatus, Ticket, TicketSource, UnknownCause,
};

use crate::api::cut;
use crate::config::GitHubRepository;

/// The longest body or comment, in bytes.
pub const MAX_BODY: usize = 65_536;

/// The longest title, in bytes.
pub const MAX_TITLE: usize = 256;

/// The most the generated parts of a body or comment take, in bytes.
pub const MAX_FIXED: usize = 4_096;

/// The most questions one comment shows; the rest are counted in a
/// generated line. 64 keeps the headings inside [`MAX_FIXED`] and leaves
/// each question at least 960 bytes.
pub const MAX_QUESTIONS: usize = 64;

/// The longest citation permalink; a longer one (a very long path) is left
/// out, and the path still shows in the code block.
pub const MAX_LINK: usize = 1_024;

/// The longest ticket key shown outside the `Fixes` line.
pub const MAX_KEY: usize = 64;

/// The longest run id or evidence reference shown.
pub const MAX_ID: usize = 128;

/// Whether `c` is shown as an escape: Cc except LF and TAB when
/// `keep_lines`, U+2028, U+2029 and `Default_Ignorable_Code_Point`.
fn escaped(c: char, keep_lines: bool) -> bool {
    (c.is_control() && !(keep_lines && (c == '\n' || c == '\t')))
        || c == '\u{2028}'
        || c == '\u{2029}'
        || is_default_ignorable(c)
}

fn escape_with(text: &str, keep_lines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if escaped(c, keep_lines) {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Agent or reporter text for a code block: every character of the rule
/// above as `\u{XXXX}`; LF and TAB stay.
pub fn escape(text: &str) -> String {
    escape_with(text, true)
}

/// Whether `text` ends with `suffix`, ignoring ASCII case.
fn ends_with_ci(text: &str, suffix: &str) -> bool {
    let (t, s) = (text.as_bytes(), suffix.as_bytes());
    t.len() >= s.len() && t[t.len() - s.len()..].eq_ignore_ascii_case(s)
}

/// Whether `text` starts with `prefix`, ignoring ASCII case.
fn starts_with_ci(text: &str, prefix: &str) -> bool {
    let (t, p) = (text.as_bytes(), prefix.as_bytes());
    t.len() >= p.len() && t[..p.len()].eq_ignore_ascii_case(p)
}

/// Free text with every GitHub reference and mention broken, visibly
/// (ADR-014, D8): `#` → `＃` (U+FF03), `@` → `＠` (U+FF20), the dot of
/// `github.com` (any case) → `․` (U+2024), and the hyphen of `GH-` (any
/// case) before a digit → `‑` (U+2011). GitHub recognises none of these
/// as a reference, mention or URL, in Markdown or in a commit message.
pub fn neutralize(text: &str) -> String {
    let [hash, at, dot, hyphen] = &SUBSTITUTIONS;
    let mut out = String::with_capacity(text.len());
    for (i, c) in text.char_indices() {
        let (before, after) = (&text[..i], &text[i + c.len_utf8()..]);
        let replacement = if c == hash.original {
            hash.replacement
        } else if c == at.original {
            at.replacement
        } else if c == dot.original
            && ends_with_ci(before, "github")
            && starts_with_ci(after, "com")
        {
            dot.replacement
        } else if c == hyphen.original
            && ends_with_ci(before, "gh")
            && after.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            hyphen.replacement
        } else {
            c
        };
        out.push(replacement);
    }
    out
}

/// One substitution of [`neutralize`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Substitution {
    /// The character replaced.
    pub original: char,
    /// What replaces it.
    pub replacement: char,
    /// Where it is replaced, as the reader's note says it: empty for
    /// everywhere.
    pub context: &'static str,
    /// An input that triggers it, for the test that keeps the note and the
    /// function in step.
    pub sample: &'static str,
}

/// Every substitution [`neutralize`] makes, in the order the reader's note
/// lists them. The function reads its characters from here, and the note
/// in every body and comment ([`substitutions_note`]) is built from here,
/// so a reader can undo each one (ADR-014, D8).
pub const SUBSTITUTIONS: [Substitution; 4] = [
    Substitution {
        original: '#',
        replacement: '\u{FF03}',
        context: "",
        sample: "#1",
    },
    Substitution {
        original: '@',
        replacement: '\u{FF20}',
        context: "",
        sample: "@user",
    },
    Substitution {
        original: '.',
        replacement: '\u{2024}',
        context: " in `github.com`",
        sample: "github.com",
    },
    Substitution {
        original: '-',
        replacement: '\u{2011}',
        context: " in `GH-` before a digit",
        sample: "GH-1",
    },
];

/// The reader's note on what [`escape`] and [`neutralize`] change, built
/// from [`SUBSTITUTIONS`]: each character, its replacement and the
/// replacement's code point, so a reader who searches for a quoted line
/// can undo them.
pub fn substitutions_note() -> String {
    let listed: Vec<String> = SUBSTITUTIONS
        .iter()
        .map(|s| {
            format!(
                "`{}`{} as `{}` (U+{:04X})",
                s.original,
                s.context,
                s.replacement,
                u32::from(s.replacement)
            )
        })
        .collect();
    format!(
        "control and invisible characters in it are shown as `\\u{{XXXX}}` escapes, and so that it cannot link to an issue or mention anyone, {}; undo these to search the repository for a quoted line",
        listed.join(", ")
    )
}

/// Agent or reporter text as it is shown: escaped, then neutralized.
fn free(text: &str, keep_lines: bool) -> String {
    neutralize(&escape_with(text, keep_lines))
}

/// The pull request's title: `Fix: ` and the ticket's title, escaped (LF
/// and TAB too) and neutralized, at most [`MAX_TITLE`] bytes; a longer one
/// is cut at a char boundary and ends with `…`.
pub fn title(ticket_title: &str) -> String {
    let full = format!("Fix: {}", free(ticket_title, false));
    if full.len() <= MAX_TITLE {
        return full;
    }
    format!("{}…", cut(&full, MAX_TITLE - '…'.len_utf8()))
}

/// `text` when it is 1 to `max` bytes of `[A-Za-z0-9._-]`: the only form
/// of a key, id or reference shown outside code blocks.
pub fn safe_id(text: &str, max: usize) -> Option<&str> {
    let ok = (1..=max).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then_some(text)
}

/// The issue number of a GitHub ticket key: `[1-9][0-9]*` up to
/// `u64::MAX`. `0`, `0123`, `+1`, fullwidth digits and surrounding spaces
/// are refused.
pub fn github_issue_number(key: &str) -> Option<u64> {
    let bytes = key.as_bytes();
    let ok = bytes.first().is_some_and(|b| (b'1'..=b'9').contains(b))
        && bytes.iter().all(u8::is_ascii_digit);
    if ok { key.parse().ok() } else { None }
}

/// A GitHub ticket key, `owner/name#N`: the repository under
/// [`GitHubRepository::parse`]'s rules (ASCII only, so a confusable or
/// non-ASCII owner is refused) and the issue number under
/// [`github_issue_number`]'s.
pub fn github_ticket(key: &str) -> Option<(GitHubRepository, u64)> {
    let (repository, number) = key.rsplit_once('#')?;
    Some((
        GitHubRepository::parse(repository)?,
        github_issue_number(number)?,
    ))
}

/// The issue number of `ticket` in `repository`: a GitHub ticket whose key
/// names this repository (ASCII case-insensitive, as GitHub compares
/// names), or `None`. Only such a ticket gets `Fixes #N` and a questions
/// comment (ADR-014, D7 and D8).
pub fn issue_in(ticket: &Ticket, repository: &GitHubRepository) -> Option<u64> {
    if ticket.source != TicketSource::GitHub {
        return None;
    }
    let (named, number) = github_ticket(&ticket.key)?;
    repository.is(&named.full_name()).then_some(number)
}

/// The tracker's name.
pub fn source_label(source: TicketSource) -> &'static str {
    match source {
        TicketSource::GitHub => "GitHub",
        TicketSource::GitLab => "GitLab",
        TicketSource::Jira => "Jira",
        TicketSource::Sentry => "Sentry",
    }
}

/// The ticket's key as shown, neutralized: `owner/name＃N` for a GitHub
/// key of that form, a [`safe_id`] of at most [`MAX_KEY`] bytes otherwise.
fn shown_key(ticket: &Ticket) -> Option<String> {
    match ticket.source {
        TicketSource::GitHub => github_ticket(&ticket.key)
            .map(|(repository, n)| neutralize(&format!("{}#{n}", repository.full_name()))),
        _ => safe_id(&ticket.key, MAX_KEY).map(neutralize),
    }
}

/// A run id or evidence reference as shown: a [`safe_id`] of at most
/// [`MAX_ID`] bytes, neutralized (`GH-1` is a safe id).
fn shown_id(text: &str) -> Option<String> {
    safe_id(text, MAX_ID).map(neutralize)
}

/// The pushed commit's message, generated with no closing keyword:
/// `boneli: fix for <Source> ticket <key>`, a blank line and `Run <id>`.
/// A key or run id outside the safe forms is left out.
pub fn commit_message(ticket: &Ticket, run: &RunId) -> String {
    let source = source_label(ticket.source);
    let mut message = match shown_key(ticket) {
        Some(key) => format!("boneli: fix for {source} ticket {key}\n"),
        None => format!("boneli: fix for a {source} ticket\n"),
    };
    if let Some(id) = shown_id(run.as_str()) {
        message.push_str(&format!("\nRun {id}\n"));
    }
    message
}

/// The permalink of `path` at `line` on `base`: every byte of the path
/// outside `[A-Za-z0-9._~/-]` percent-encoded, and so are the dot of
/// `github.com` and the hyphen of `GH-<digit>` (any case), the two
/// reference forms the agent-chosen path could still spell inside the URL
/// ([`neutralize`]'s rule; `#` and `@` are encoded anyway). The URL
/// decodes to the same path.
pub fn permalink(repository: &GitHubRepository, base: &str, path: &str, line: u32) -> String {
    let mut encoded = String::with_capacity(path.len());
    for (i, b) in path.bytes().enumerate() {
        let (before, after) = (&path.as_bytes()[..i], &path.as_bytes()[i + 1..]);
        let ci_end = |s: &[u8]| {
            before.len() >= s.len() && before[before.len() - s.len()..].eq_ignore_ascii_case(s)
        };
        let reference = (b == b'.'
            && ci_end(b"github")
            && after.len() >= 3
            && after[..3].eq_ignore_ascii_case(b"com"))
            || (b == b'-' && ci_end(b"gh") && after.first().is_some_and(u8::is_ascii_digit));
        if !reference
            && (b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-'))
        {
            encoded.push(char::from(b));
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    format!(
        "https://github.com/{}/{}/blob/{base}/{encoded}#L{line}",
        repository.owner(),
        repository.name()
    )
}

/// The label of a test result.
pub fn test_status_label(status: TestStatus) -> &'static str {
    match status {
        TestStatus::Passed => "passes",
        TestStatus::FailedOnAssertion => "fails on an assertion",
        TestStatus::FailedToBuild => "fails to build",
        TestStatus::Errored => "errors",
        TestStatus::TimedOut => "times out",
        TestStatus::Unknown => "unknown",
    }
}

/// The label of a check result.
pub fn check_status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Passed => "passed",
        CheckStatus::Failed => "failed",
        CheckStatus::NotConfigured => "not configured",
        CheckStatus::Unknown => "unknown",
    }
}

/// The label of a lint or typecheck result (ADR-084, D6; ADR-091, D7): the
/// case, and in brackets what the gate observed, as counts only, never a
/// path. A `Passed` claims the check was clean on the fix and reported its
/// plant in each changed file that could carry one, and nothing about the
/// files the fix does not change. A switch-off says which evidence failed
/// the fix: the base pod's exit or its output's names; a sample says how
/// many places were probed.
pub fn code_check_label(status: CodeCheckStatus) -> String {
    match status {
        CodeCheckStatus::Passed { places } => {
            format!("passed (clean; read every changed file it could be probed in: {places})")
        }
        CodeCheckStatus::Failed(CodeCheckFailure::Findings) => {
            "failed (findings with the fix)".to_owned()
        }
        CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff { missed, basis }) => {
            // `missed` counts the files planted on the base, changed,
            // added or not: by the exit the check read at least one of
            // them there (ADR-084, D4), by the names each (ADR-091, D6).
            match basis {
                SwitchBasis::Exit if missed.get() == 1 => {
                    "failed (switched off by the fix: 1 file read on the base, not with the fix)"
                        .to_owned()
                }
                SwitchBasis::Exit => format!(
                    "failed (switched off by the fix: at least 1 of {missed} files read on the base, not with the fix)"
                ),
                SwitchBasis::Named => format!(
                    "failed (switched off by the fix: {} its output named on the base, not read with the fix)",
                    files(missed)
                ),
            }
        }
        CodeCheckStatus::Unknown(UnknownCause::Outcomes) => {
            "unknown (its outcomes on the base and with the fix decide nothing)".to_owned()
        }
        CodeCheckStatus::Unknown(UnknownCause::ProbeBroken) => {
            "unknown (a probe run was broken)".to_owned()
        }
        CodeCheckStatus::Unknown(UnknownCause::TooManyDropped) => {
            "unknown (the fix stopped importing more unchanged files than the probe could plant)"
                .to_owned()
        }
        CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable) => {
            "unknown (the fix may hide an unchanged file the probe cannot plant)".to_owned()
        }
        CodeCheckStatus::NotConfigured(reason) => match reason {
            NotConfiguredReason::NotDeclared => "not configured".to_owned(),
            NotConfiguredReason::NotProbed => {
                "not configured (clean, not probed for this fix)".to_owned()
            }
            NotConfiguredReason::NoPlace => {
                "not configured (no changed file is one its probe covers)".to_owned()
            }
            NotConfiguredReason::Unprobeable { files } => {
                format!(
                    "not configured ({} could not be probed)",
                    changed_files(files)
                )
            }
            NotConfiguredReason::NotRead(misses) => {
                format!(
                    "not configured (did not read {} of {} probed)",
                    misses.missed(),
                    changed_files(misses.places())
                )
            }
            NotConfiguredReason::SetupChangedPlace { places } => format!(
                "not configured (setup changed a probed file; {} probed)",
                changed_files(places)
            ),
            NotConfiguredReason::TooManyPlaces(sample) => format!(
                "not configured ({}; {} of them, drawn at random, probed one by one)",
                changed_files(sample.places()),
                sample.probed()
            ),
        },
    }
}

/// `1 file`, `n files`.
fn files(n: NonZeroU32) -> String {
    if n.get() == 1 {
        "1 file".to_owned()
    } else {
        format!("{n} files")
    }
}

/// `1 changed file`, `n changed files`.
fn changed_files(n: NonZeroU32) -> String {
    if n.get() == 1 {
        "1 changed file".to_owned()
    } else {
        format!("{n} changed files")
    }
}

/// Micro-USD as dollars with six decimals: `$1.234567`.
pub fn usd(micro_usd: u64) -> String {
    format!("${}.{:06}", micro_usd / 1_000_000, micro_usd % 1_000_000)
}

/// Milliseconds as seconds with three decimals: `3723.456 s`.
pub fn seconds(ms: u64) -> String {
    format!("{}.{:03} s", ms / 1_000, ms % 1_000)
}

/// `value` rendered, with `at least ` in front when it saturated at
/// `u64::MAX` (ADR-002, D3).
fn amount(value: u64, show: fn(u64) -> String) -> String {
    if value == u64::MAX {
        format!("at least {}", show(value))
    } else {
        show(value)
    }
}

/// Shares `budget` bytes over blocks that need `needs` bytes: every block
/// gets min(its need, an equal share of what is left), smallest needs
/// first, so what a small block leaves passes on to the larger ones. The
/// sum never exceeds `budget`, and a block whose need fits gets all of it.
pub fn water_fill(budget: usize, needs: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..needs.len()).collect();
    order.sort_by_key(|&i| (needs[i], i));
    let mut shares = vec![0; needs.len()];
    let mut left = budget;
    for (k, &i) in order.iter().enumerate() {
        let share = left / (needs.len() - k);
        shares[i] = needs[i].min(share);
        left -= shares[i];
    }
    shares
}

/// A piece of a block: generated text (all or nothing), or escaped agent
/// text for a code block (cut anywhere).
enum Unit {
    Generated(String),
    Code(String),
}

impl Unit {
    fn render(&self) -> String {
        match self {
            Unit::Generated(text) => format!("{text}\n\n"),
            Unit::Code(text) => {
                let mut out = String::with_capacity(text.len() + 16);
                for line in text.split('\n') {
                    out.push_str("    ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
                out
            }
        }
    }
}

/// Agent text as a block unit: a code block, or a generated `(empty)`.
fn agent_text(text: &str) -> Unit {
    if text.is_empty() {
        Unit::Generated("_(empty)_".to_owned())
    } else {
        Unit::Code(free(text, true))
    }
}

/// A block: its units and the marker it ends with when cut.
struct Block {
    units: Vec<Unit>,
    marker: String,
}

impl Block {
    fn need(&self) -> usize {
        self.units.iter().map(|u| u.render().len()).sum()
    }

    /// The block in at most `share` bytes, and whether it was cut.
    fn render(&self, share: usize) -> (String, bool) {
        let full: String = self.units.iter().map(Unit::render).collect();
        if full.len() <= share {
            return (full, false);
        }
        let marker = format!("{}\n\n", self.marker);
        let limit = share.saturating_sub(marker.len());
        let mut out = String::new();
        for unit in &self.units {
            let rendered = unit.render();
            if out.len() + rendered.len() <= limit {
                out.push_str(&rendered);
                continue;
            }
            let room = limit - out.len();
            if let Unit::Code(_) = unit
                && room >= 8
            {
                // Two bytes stay for the line end and the blank line.
                out.push_str(cut(&rendered, room - 2));
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
            }
            break;
        }
        if out.len() + marker.len() <= share {
            out.push_str(&marker);
        }
        (out, true)
    }
}

/// A rendered body or comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The Markdown.
    pub text: String,
    /// The bytes of the generated parts.
    pub fixed: usize,
    /// The blocks that were cut, by index in render order.
    pub cut: Vec<usize>,
}

/// One part of a document: generated text or a shared block.
enum Part {
    Fixed(String),
    Block(Block),
}

fn assemble(parts: Vec<Part>) -> Rendered {
    let fixed: usize = parts
        .iter()
        .map(|p| match p {
            Part::Fixed(text) => text.len(),
            Part::Block(_) => 0,
        })
        .sum();
    let needs: Vec<usize> = parts
        .iter()
        .filter_map(|p| match p {
            Part::Block(block) => Some(block.need()),
            Part::Fixed(_) => None,
        })
        .collect();
    let shares = water_fill(MAX_BODY.saturating_sub(fixed), &needs);
    let mut text = String::new();
    let mut cut_blocks = Vec::new();
    let mut k = 0;
    for part in parts {
        match part {
            Part::Fixed(fixed) => text.push_str(&fixed),
            Part::Block(block) => {
                let (rendered, was_cut) = block.render(shares[k]);
                if was_cut {
                    cut_blocks.push(k);
                }
                text.push_str(&rendered);
                k += 1;
            }
        }
    }
    Rendered {
        text,
        fixed,
        cut: cut_blocks,
    }
}

fn cut_marker(reference: &str) -> String {
    match shown_id(reference) {
        Some(r) => format!(
            "_Cut here to fit GitHub's limit of 65,536 bytes; the full text is the run's evidence `{r}`._"
        ),
        None => {
            "_Cut here to fit GitHub's limit of 65,536 bytes; the full text is in the run's evidence._"
                .to_owned()
        }
    }
}

fn utf8_note(what: &str, content: &[u8]) -> String {
    if std::str::from_utf8(content).is_ok() {
        String::new()
    } else {
        format!("_The {what} is not valid UTF-8; the bytes that are not are shown as U+FFFD._\n\n")
    }
}

/// `n` in decimal with a comma between groups of three digits: `1,245`.
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (k, digit) in digits.chars().enumerate() {
        if k > 0 && (digits.len() - k).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// What the baseline of a suite with a declared part compared (ADR-125,
/// D1), one sentence per suite. A name in the format's own form stands in
/// inline code; any other, which the format refuses, goes into a code
/// block under its sentence, cut at [`MAX_ID`] bytes, so no suite name is
/// ever markup.
fn scope_block(scopes: &[BaselineScope]) -> Block {
    let mut units = Vec::new();
    for s in scopes {
        let ran = format!(
            "ran {} of its {} test files before and after the fix; a test outside them was not compared.",
            grouped(s.files),
            grouped(s.of)
        );
        match shown_id(&s.suite) {
            Some(name) => units.push(Unit::Generated(format!("The suite `{name}` {ran}"))),
            None => {
                units.push(Unit::Generated(format!("The suite named below {ran}")));
                let name = free(&s.suite, false);
                units.push(agent_text(cut(&name, MAX_ID)));
            }
        }
    }
    Block {
        units,
        marker: "_Cut here to fit GitHub's limit of 65,536 bytes: more suites ran a part of their test files only._"
            .to_owned(),
    }
}

/// The pull request's body (ADR-014, D8): the ticket line (`Fixes #N` for
/// a GitHub ticket), the root cause with a permalink per citation, the
/// analysis, the reproduction test, the results, how much of a suite they
/// compared when its configuration declares a part of it (ADR-125, D1),
/// the cost, the overrun statement and a footer.
pub fn pull_request_body(request: &PullRequest, repository: &GitHubRepository) -> Rendered {
    let ticket = &request.ticket;
    let source = source_label(ticket.source);
    let ticket_line = match (issue_in(ticket, repository), shown_key(ticket)) {
        (Some(number), _) => format!("Fixes #{number}"),
        (None, Some(key)) => format!("Ticket: {source} `{key}`"),
        (None, None) => format!("Ticket: {source} (its key is not shown)"),
    };
    let base = request.base.as_str();
    let n = request.citations.len();
    let mut citations = Vec::new();
    for (k, citation) in request.citations.iter().enumerate() {
        let link = permalink(repository, base, &citation.path, citation.line);
        citations.push(Unit::Generated(if link.len() <= MAX_LINK {
            format!("[Citation {} of {n}]({link})", k + 1)
        } else {
            format!(
                "Citation {} of {n} (its path is too long for a link)",
                k + 1
            )
        }));
        citations.push(Unit::Code(free(
            &format!("{}:{}\n{}", citation.path, citation.line, citation.quote),
            true,
        )));
    }
    if citations.is_empty() {
        citations.push(Unit::Generated("_(no citations)_".to_owned()));
    }
    let analysis = String::from_utf8_lossy(&request.analysis.content);
    let test = String::from_utf8_lossy(&request.test.content);
    let analysis_ref = request.analysis.reference.as_str();

    let checks = &request.checks;
    let rows = [
        (
            "Reproduction test",
            "fails on an assertion",
            test_status_label(checks.reproduction_test).to_owned(),
        ),
        (
            "Reproduction test unchanged by the fix",
            "not run",
            check_status_label(checks.reproduction_test_unchanged).to_owned(),
        ),
        (
            "Previously green tests",
            "not run",
            check_status_label(checks.previously_green_tests).to_owned(),
        ),
        ("Lint", "not run", code_check_label(checks.lint)),
        ("Typecheck", "not run", code_check_label(checks.typecheck)),
    ];
    let mut results =
        "### Results\n\n| Check | Before the fix | With the fix |\n| --- | --- | --- |\n"
            .to_owned();
    for (check, before, after) in rows {
        results.push_str(&format!("| {check} | {before} | {after} |\n"));
    }
    results.push('\n');

    let spent = request.spent;
    let mut cost = format!(
        "### Cost\n\nThe run cost {} and took {} of job time.\n\n",
        amount(spent.cost_micro_usd, usd),
        amount(spent.duration_ms, seconds)
    );
    if let Some(overrun) = &request.overrun {
        let (limit, used, budget) = match overrun.dimension {
            BudgetDimension::Cost => (
                "cost",
                amount(overrun.spent.cost_micro_usd, usd),
                usd(overrun.budget.cost_micro_usd),
            ),
            BudgetDimension::Duration => (
                "job time",
                amount(overrun.spent.duration_ms, seconds),
                seconds(overrun.budget.duration_ms),
            ),
        };
        cost.push_str(&format!(
            "**Over budget.** The verify job took the run past its {limit} limit: it used {used} against a limit of {budget}. Boneli opened this pull request because the fix passed every gate, and opening it spends no budget.\n\n"
        ));
    }

    let mut footer = "---\n\n".to_owned();
    if let Some(run) = shown_id(request.run.as_str()) {
        footer.push_str(&format!("Run `{run}`. "));
    }
    let evidence: Vec<String> = [
        ("diff", &request.diff.reference),
        ("test", &request.test.reference),
        ("analysis", &request.analysis.reference),
    ]
    .iter()
    .filter_map(|(what, r)| shown_id(r.as_str()).map(|r| format!("{what} `{r}`")))
    .collect();
    if !evidence.is_empty() {
        footer.push_str(&format!("Evidence: {}. ", evidence.join(", ")));
    }
    footer.push_str("Boneli never merges; a human reviews and merges this pull request.\n");

    let mut parts = vec![
        Part::Fixed(format!(
            "{ticket_line}\n\nBoneli reproduced this bug with a failing test, traced it to the cited lines and verified this fix in a clean sandbox. Text written by the agent or the reporter is shown as code; {}.\n\n### Root cause\n\n",
            substitutions_note()
        )),
        Part::Block(Block {
            units: citations,
            marker: cut_marker(analysis_ref),
        }),
        Part::Fixed(format!(
            "### Analysis\n\n{}",
            utf8_note("analysis", &request.analysis.content)
        )),
        Part::Block(Block {
            units: vec![agent_text(&analysis)],
            marker: cut_marker(analysis_ref),
        }),
        Part::Fixed(format!(
            "### Reproduction test\n\n{}",
            utf8_note("test", &request.test.content)
        )),
        Part::Block(Block {
            units: vec![agent_text(&test)],
            marker: cut_marker(request.test.reference.as_str()),
        }),
        Part::Fixed(results),
    ];
    if !request.baseline_scope.is_empty() {
        parts.push(Part::Block(scope_block(&request.baseline_scope)));
    }
    parts.push(Part::Fixed(format!("{cost}{footer}")));
    assemble(parts)
}

/// The questions comment (ADR-014, D8): a generated intro and each
/// question in a code block under its own heading, at most
/// [`MAX_QUESTIONS`] of them.
pub fn questions_comment(questions: &[String]) -> Rendered {
    let n = questions.len();
    let mut parts = vec![Part::Fixed(format!(
        "Boneli needs more information before it can reproduce this bug. The questions below were written by its agent and are shown as code; {}.\n\n",
        substitutions_note()
    ))];
    for (k, question) in questions.iter().take(MAX_QUESTIONS).enumerate() {
        parts.push(Part::Fixed(format!("### Question {} of {n}\n\n", k + 1)));
        parts.push(Part::Block(Block {
            units: vec![agent_text(question)],
            marker: "_Cut here to fit GitHub's limit of 65,536 bytes._".to_owned(),
        }));
    }
    if n > MAX_QUESTIONS {
        parts.push(Part::Fixed(format!(
            "_{} more questions are not shown: a comment shows at most {MAX_QUESTIONS}._\n",
            n - MAX_QUESTIONS
        )));
    }
    assemble(parts)
}
