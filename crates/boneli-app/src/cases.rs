//! The `Cases` port: a set of benchmark cases, read whole and validated,
//! and the record of each case's build (ADR-100, D5).
//!
//! A case is the visible part the debugger may see, the hidden part it may
//! not (`boneli_domain::case`, ADR-100 D2), and the sources `BuildCase`
//! (#16 part 4) builds from: the repository and commit the base comes
//! from, the original fix or the injection, the oracle's bytes and the
//! replica configuration. The adapter reads every source a case has on
//! every [`Cases::read`] and derives a [`SourceStamp`] from them; the
//! build record that [`Cases::write_built`] writes carries the stamp it
//! was built from, and a later read whose stamp differs is
//! [`CasesError::Stale`], so a case edited after its build is never taken
//! as validated.
//!
//! An error names the case and the key, never a hidden value (a fix line,
//! a listed canary, the oracle's path or content): it may reach a log.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use alloc::collections::BTreeSet;
use alloc::format;

use boneli_domain::case_text::FORGE_HOSTS;
use boneli_domain::values::is_blank;
use boneli_domain::{
    Allowance, CaseError, CaseId, CaseKind, CaseSet, Category, CommitSha, CommitText, Date,
    FixChecks, Hidden, LeakClass, PatchLimits, Probe, TestStatus, TicketSource, TruthSpan, Visible,
    judge_guess,
};

use crate::git::RepoUrl;
use crate::replica::ReplicaConfig;

/// What the adapter derives from the bytes of every source of a case, so
/// that two reads of unchanged sources give equal stamps and an edit of
/// any source gives another. Opaque to the core; the adapter states what
/// it covers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceStamp(Vec<u8>);

impl SourceStamp {
    /// Wraps a stamp the adapter derived.
    pub fn new(bytes: Vec<u8>) -> SourceStamp {
        SourceStamp(bytes)
    }

    /// The stamp as derived.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The sources of a case that are neither visible nor hidden text: where
/// the base comes from and the bytes `BuildCase` turns into commits and
/// pods (ADR-100, D5). Hidden values all the same: the fix, the injection
/// and the oracle never reach the debugger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseSource {
    /// The case repository the source commit is fetched from.
    pub repo: RepoUrl,
    /// `base.upstream`: the upstream repository's name as its forge writes
    /// it (`owner/name`), required for a real case, optional for an
    /// injected one. A hidden value: [`CaseText::assemble`] also lists it
    /// among the hidden part's canaries, as the last one, so L10 scans the
    /// visible text for it (ADR-100, D4 and D5).
    pub upstream: Option<String>,
    /// The source commit: the tree the base is built from.
    pub commit: CommitSha,
    /// The original fix in the Git adapter's diff format, for a real case
    /// only; `None` for an injected one.
    pub fix: Option<Vec<u8>>,
    /// The injection in the Git adapter's diff format, for an injected
    /// case only; `None` for a real one.
    pub injection: Option<Vec<u8>>,
    /// The oracle test file's bytes, which `BuildCase` adds at the hidden
    /// part's oracle path.
    pub oracle: Vec<u8>,
    /// The replica configuration, always the operator's.
    pub replica: ReplicaConfig,
}

/// What validation observed (ADR-100, D7, #16 part 4): the reproduction
/// pre-check's status of the oracle on the base, and the observations of
/// the two fix gates of the original fix. Statuses only, no text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validation {
    /// The oracle's status on the base.
    pub reproduction: TestStatus,
    /// The observations of the first and the second fix gate.
    pub fix_gates: [FixChecks; 2],
}

/// The record of a case's build: the two commits `BuildCase` pushed and
/// what validation observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    /// The base commit the debugger starts from.
    pub base: CommitSha,
    /// The base plus the original fix.
    pub fixed: CommitSha,
    /// What validation observed.
    pub validation: Validation,
}

/// One case as [`Cases::read`] gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// What the debugger may see.
    pub visible: Visible,
    /// What it may not.
    pub hidden: Hidden,
    /// The sources the build takes.
    pub source: CaseSource,
    /// The stamp of the sources as read.
    pub stamp: SourceStamp,
    /// The build record, or `None` for a case not built.
    pub built: Option<Built>,
    /// The probe records [`Cases::write_probe`] wrote (ADR-115, D3), in
    /// the adapter's order: not stamped, and each judged again against
    /// the current truth on every read ([`check_probe_record`]). The
    /// author's records are in `hidden`.
    pub probes: Vec<Probe>,
}

/// Why a call of the port failed. Each case has a fixed side, so none
/// carries a `FaultOrigin` (ADR-087): `UnknownId`, `Invalid`, `Stale`,
/// `AlreadyBuilt`, `NotBuilt` and `AlreadyProbed` are the case author's
/// (or the operator's) to correct, `Storage` the host's.
/// No variant holds a hidden value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasesError {
    /// The set holds no case with this id.
    UnknownId(CaseId),
    /// A case's stored source breaks a rule of the format or of the case
    /// model, or a stored node is not what the format allows.
    Invalid {
        /// The case as stored: its id, or a name in the set that is no
        /// case id; empty for the set itself (`root`), which shows as
        /// `case set`.
        case: String,
        /// The key or file in the adapter's own spelling (`oracle.path`,
        /// `leakage.canaries[1]`, `ticket.md`).
        key: String,
        /// What is wrong with it, without the value.
        detail: String,
    },
    /// A source of a built case changed since its build, or
    /// [`Cases::write_built`] got a stamp that is not the case's current
    /// one.
    Stale(CaseId),
    /// [`Cases::write_built`] on a case that has a build record.
    AlreadyBuilt(CaseId),
    /// [`Cases::write_probe`] on a case without a build record.
    NotBuilt(CaseId),
    /// [`Cases::write_probe`] of a model the case has a written record of.
    AlreadyProbed(CaseId),
    /// The storage failed. `case` and `key` name where, as in `Invalid`;
    /// `case` is empty for the set itself, which shows as `case set`.
    Storage {
        /// The case as stored, or empty.
        case: String,
        /// The key or file.
        key: String,
        /// What failed, without any value read.
        detail: String,
    },
}

impl fmt::Display for CasesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CasesError::UnknownId(id) => write!(f, "case {}: no such case", id.as_str()),
            CasesError::Invalid { case, key, detail } if case.is_empty() => {
                write!(f, "case set: {key}: {detail}")
            }
            CasesError::Invalid { case, key, detail } => {
                write!(f, "case {case}: {key}: {detail}")
            }
            CasesError::Stale(id) => write!(
                f,
                "case {}: a source changed since the build record was written",
                id.as_str()
            ),
            CasesError::AlreadyBuilt(id) => {
                write!(f, "case {}: already has a build record", id.as_str())
            }
            CasesError::NotBuilt(id) => write!(f, "case {}: has no build record", id.as_str()),
            CasesError::AlreadyProbed(id) => write!(
                f,
                "case {}: already has a probe record of this model",
                id.as_str()
            ),
            CasesError::Storage { case, key, detail } if case.is_empty() => {
                write!(f, "case set: {key}: storage failed: {detail}")
            }
            CasesError::Storage { case, key, detail } => {
                write!(f, "case {case}: {key}: storage failed: {detail}")
            }
        }
    }
}

/// A set of benchmark cases (ADR-100, D5).
pub trait Cases {
    /// Every case id in the set, in ascending byte order. Which stored
    /// names are the set's is the adapter's format: a name of the set
    /// that is no case id is [`CasesError::Invalid`], so nothing of the
    /// set is skipped (the file adapter: also a root entry that is no
    /// directory). A case id is listed without its case being read: a
    /// name whose case is broken (the file adapter: or missing) is listed,
    /// and [`Cases::read`] of it is the error, [`CasesError::Invalid`] (the
    /// file adapter: `case.toml` missing for an empty directory). An adapter may keep
    /// names outside the set (the file adapter: a root entry whose name
    /// starts with `.`), which `ids` never lists.
    fn ids(&self) -> Result<Vec<CaseId>, CasesError>;

    /// The case stored under `id`, read whole: every source, its stamp
    /// and its build record. [`CasesError::UnknownId`] when the set holds
    /// none; [`CasesError::Invalid`] naming the key when a source breaks a
    /// rule, a case whose stored `id` differs from the name it is stored
    /// under included; [`CasesError::Stale`] when it has a build record
    /// whose stamp is not the stamp of the sources read now.
    fn read(&self, id: &CaseId) -> Result<Case, CasesError>;

    /// Writes the build record of the case `id`, created only, in this
    /// order: [`CasesError::UnknownId`] when the set holds no such case;
    /// any error [`Cases::read`] gives for it; [`CasesError::AlreadyBuilt`]
    /// when it has a record; [`CasesError::Stale`] when `stamp` is not the
    /// stamp of its current sources. Of two writers racing on one case at
    /// most one succeeds, and a reader never takes a partly written record
    /// for a build.
    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError>;

    /// Writes a probe record of the case `id` (ADR-115, D3) beside the
    /// case and outside its stamp, so the stamp, the build record and
    /// every calibration at that stamp stay as they were. In this order:
    /// [`CasesError::UnknownId`] when the set holds no such case; any
    /// error [`Cases::read`] gives for it; [`CasesError::NotBuilt`] when
    /// it has no build record; [`CasesError::Stale`] when `stamp` is not
    /// the stamp of its current sources; [`CasesError::AlreadyProbed`]
    /// when it has a written record whose model equals `probe`'s byte for
    /// byte, unless that record is a miss and `probe` a hit, which then
    /// replaces it; then [`check_probe_record`] against its current truth,
    /// a refusal of which is [`CasesError::Invalid`] naming the key.
    /// Created only for a miss: of writers of one model racing on one
    /// case, a miss never replaces a record and a hit replaces whatever
    /// record is there, so the record kept is a hit whenever one of them
    /// wrote a hit, and a reader never takes a partly written record for
    /// one.
    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError>;
}

/// A case's description as an author writes it, every value as written,
/// before any rule: what an adapter reads out of its format (the file
/// adapter out of `case.toml` and `ticket.md`) and turns into the case's
/// parts with [`CaseText::assemble`], so every adapter applies the same
/// rules in the same order and names the same keys (ADR-100, D5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseText {
    /// `id`.
    pub id: String,
    /// `set`: `a`, `b` or `c`.
    pub set: String,
    /// `category`: `code`, `data`, `configuration` or `runtime`.
    pub category: String,
    /// `kind`: `real` or `injected`.
    pub kind: String,
    /// `ticket.source`: `github`, `gitlab`, `jira` or `sentry`.
    pub ticket_source: String,
    /// `ticket.title`.
    pub title: String,
    /// The ticket's body (`ticket.md`).
    pub body: String,
    /// `base.repository`.
    pub repository: String,
    /// `base.upstream`, `None` where the key is absent.
    pub upstream: Option<String>,
    /// `base.commit`, the source commit.
    pub commit: String,
    /// `base.name`.
    pub name: String,
    /// `base.email`.
    pub email: String,
    /// `base.message`.
    pub message: String,
    /// `fix_commits`, `None` where the key is absent.
    pub fix_commits: Option<Vec<String>>,
    /// `fixed_on`, `None` where the key is absent.
    pub fixed_on: Option<String>,
    /// `oracle.path`.
    pub oracle_path: String,
    /// `truth`, in order.
    pub truth: Vec<TruthText>,
    /// `leakage.canaries`, in order.
    pub canaries: Vec<String>,
    /// `leakage.allow`, in order.
    pub allow: Vec<AllowText>,
    /// `probe`, in order.
    pub probes: Vec<ProbeText>,
}

/// One `truth` entry as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TruthText {
    /// `path`.
    pub path: String,
    /// The first of `lines`.
    pub start: u32,
    /// The second of `lines`.
    pub end: u32,
    /// `label`.
    pub label: String,
}

/// One `leakage.allow` entry as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowText {
    /// `class`, a name of [`class_name`].
    pub class: String,
    /// `text`.
    pub text: String,
}

/// One `probe` entry as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeText {
    /// `model`.
    pub model: String,
    /// `probed_on`.
    pub probed_on: String,
    /// `paths`, in order.
    pub paths: Vec<String>,
    /// `hit`.
    pub hit: bool,
}

/// The first rule a [`CaseText`] breaks: the key in the format's
/// spelling and what is wrong, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyProblem {
    /// The key: `oracle.path`, `truth[1].lines`, `ticket.md`.
    pub key: String,
    /// What is wrong with it.
    pub detail: &'static str,
}

/// What [`CaseText::assemble`] gives: the parts every adapter reads out
/// of the description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assembled {
    /// The visible part.
    pub visible: Visible,
    /// The hidden part.
    pub hidden: Hidden,
    /// `base.repository`.
    pub repo: RepoUrl,
    /// `base.upstream`, also the last of the hidden part's canaries.
    pub upstream: Option<String>,
    /// `base.commit`.
    pub commit: CommitSha,
}

const SETS: [(CaseSet, &str); 3] = [(CaseSet::A, "a"), (CaseSet::B, "b"), (CaseSet::C, "c")];

const CATEGORIES: [(Category, &str); 4] = [
    (Category::Code, "code"),
    (Category::Data, "data"),
    (Category::Configuration, "configuration"),
    (Category::Runtime, "runtime"),
];

const SOURCES: [(TicketSource, &str); 4] = [
    (TicketSource::GitHub, "github"),
    (TicketSource::GitLab, "gitlab"),
    (TicketSource::Jira, "jira"),
    (TicketSource::Sentry, "sentry"),
];

/// The most truth spans a case lists: the patch policy's default line
/// limit (1,000), since a span must overlap a line the original fix
/// changes and one span per changed line is the most a case needs
/// (ADR-100, D5).
pub const MAX_TRUTH_SPANS: usize = PatchLimits::DEFAULT.max_changed_lines.get() as usize;

/// The most distinct paths the truth spans of a case name: the patch
/// policy's default file limit (25), since a span must lie in a file the
/// original fix changes (ADR-100, D5).
pub const MAX_TRUTH_PATHS: usize = PatchLimits::DEFAULT.max_changed_files.get() as usize;

/// Every leak class with its name in the format, in [`LeakClass`] order.
pub const CLASS_NAMES: [(LeakClass, &str); 13] = [
    (LeakClass::Character, "character"),
    (LeakClass::Url, "url"),
    (LeakClass::ForgeHost, "forge-host"),
    (LeakClass::HostLike, "host-like"),
    (LeakClass::Reference, "reference"),
    (LeakClass::Encoded, "encoded"),
    (LeakClass::HiddenMarkup, "hidden-markup"),
    (LeakClass::HexRun, "hex-run"),
    (LeakClass::KnownCommit, "known-commit"),
    (LeakClass::FixLine, "fix-line"),
    (LeakClass::OraclePath, "oracle-path"),
    (LeakClass::OracleName, "oracle-name"),
    (LeakClass::Canary, "canary"),
];

/// The name of a leak class in the format.
pub fn class_name(class: LeakClass) -> &'static str {
    name_of(&CLASS_NAMES, class)
}

fn name_of<T: PartialEq + Copy>(table: &[(T, &'static str)], value: T) -> &'static str {
    table
        .iter()
        .find(|(v, _)| *v == value)
        .map_or("", |(_, name)| name)
}

fn value_of<T: Copy>(table: &[(T, &'static str)], name: &str) -> Option<T> {
    table.iter().find(|(_, n)| *n == name).map(|(v, _)| *v)
}

/// The longest component of `base.upstream`, in bytes: `NAME_MAX`, the
/// longest file name Linux takes; a forge that keeps a repository in a
/// directory of its owner's and its own name has none longer.
pub const MAX_UPSTREAM_PART: usize = 255;

/// The fixed detail of a `base.upstream` refusal, which never shows the
/// value.
const UPSTREAM_FORM: &str = "not `owner/name`: two components of ASCII letters, digits, \
                             `-`, `_` and `.`, each 1 to 255 bytes; the owner not starting \
                             or ending with `.` and not holding a forge host name, the name \
                             not `.` or `..` and not ending in `.git`; no scheme, host or \
                             slash at either end";

/// Whether `value` is an upstream's name as the ticket writes it (ADR-100,
/// D2): exactly `owner/name`, each component of ASCII letters, digits,
/// `-`, `_` and `.` and 1 to [`MAX_UPSTREAM_PART`] bytes; the owner
/// neither starts nor ends with `.` (so it is not `.` or `..` either) and
/// holds none of the leak scan's forge host names
/// ([`FORGE_HOSTS`](boneli_domain::case_text::FORGE_HOSTS)) in any ASCII
/// case, wherever in the owner it stands: at the start
/// (`github.com.example`) and as the whole owner it is a host written
/// where the owner goes, at the end (`acme.github.io`) a name under one,
/// and in the middle it cannot be told from either; the scan finds a host
/// at all three too (L3), so a ticket that names such an owner is refused
/// whatever this value is. The name is not `.` or `..` and does not end in
/// `.git` in any ASCII case (L10 matches in any). So no scheme, no host the scan knows,
/// no leading or trailing slash: L10 scans for the value as written, and a
/// URL or a `.git` suffix would never match a ticket that names
/// `owner/name`. A forge with more levels in a path is named by its last
/// two components; a GitLab group, a Gitea or a Forgejo owner may hold a
/// `.`. A host the scan does not know (a self-hosted forge's) written as
/// the owner passes: L10 then scans for `host/owner`, and a ticket that
/// names the real `owner/name` is not caught by it.
pub fn upstream_form(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let sized = |part: &str| (1..=MAX_UPSTREAM_PART).contains(&part.len());
    let lower = owner.to_ascii_lowercase();
    sized(owner)
        && sized(name)
        && owner.bytes().all(allowed)
        && !owner.starts_with('.')
        && !owner.ends_with('.')
        && !FORGE_HOSTS.iter().any(|host| lower.contains(host))
        && name.bytes().all(allowed)
        && name != "."
        && name != ".."
        && !name
            .get(name.len().saturating_sub(4)..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".git"))
}

fn problem(key: impl Into<String>, detail: &'static str) -> KeyProblem {
    KeyProblem {
        key: key.into(),
        detail,
    }
}

/// Whether a case holds the change its kind names (ADR-100, D5): a real
/// case the fix (`fix.diff`) and no injection, an injected one the
/// injection (`injection.diff`) and no fix. The change it must not hold is
/// named first, then the one it lacks.
pub fn change_problem(kind: &CaseKind, fix: bool, injection: bool) -> Option<KeyProblem> {
    match kind {
        CaseKind::Real { .. } if injection => Some(problem(
            "injection.diff",
            "only an injected case has an injection",
        )),
        CaseKind::Real { .. } if !fix => Some(problem("fix.diff", "missing for a real case")),
        CaseKind::Injected if fix => Some(problem("fix.diff", "only a real case has a fix")),
        CaseKind::Injected if !injection => {
            Some(problem("injection.diff", "missing for an injected case"))
        }
        _ => None,
    }
}

/// What a [`CaseError`] says, without a value.
fn describe(error: &CaseError) -> &'static str {
    match error {
        CaseError::InvalidCaseId => {
            "not 1 to 64 bytes of [a-z0-9-] that start and end with [a-z0-9]"
        }
        CaseError::InvalidDate => "not a YYYY-MM-DD date of the Gregorian calendar",
        CaseError::BlankTitle => "blank",
        CaseError::TitleTooLong => "longer than 256 bytes",
        CaseError::BodyTooLong => "longer than 65,536 bytes",
        CaseError::TruthPath(_) => "fails the citation path rule",
        CaseError::TruthStartZero => "starts on line 0; lines count from 1",
        CaseError::TruthReversed => "ends before it starts",
        CaseError::BlankTruthLabel => "blank",
        CaseError::OraclePath(_) => "fails the citation path rule",
        CaseError::OracleNotPrintable => "holds a byte outside printable ASCII",
        CaseError::OracleSpaceAtEdge => "a component starts or ends with a space",
        CaseError::OracleSpaceRun => "a component holds a run of two or more spaces",
        CaseError::NoFixCommit => "a real case names at least one fix commit",
        CaseError::NoListedCanary => "a real case lists at least one canary",
        CaseError::BlankCanary { .. } => "blank",
        CaseError::CanaryNotPrintable { .. } => "holds a byte outside printable ASCII",
        CaseError::CanarySpaceAtEdge { .. } => "starts or ends with a space",
        CaseError::InjectionForKind => "the change does not match the kind",
        CaseError::HardClassAllowed(_) => "names a class that cannot be acknowledged",
        CaseError::EmptyAllowance => "empty",
        CaseError::BlankProbeModel => "blank",
        CaseError::ProbePath { .. } => "fails the citation path rule",
    }
}

/// The longest model name of a record the program writes, in bytes
/// (ADR-115, D3): the Claude Code adapter's bound on the `--model` value
/// (`MAX_MODEL_BYTES`, 128), so every model a probe job can run under
/// fits, and the file adapter's cap on a record holds.
pub const MAX_PROBE_MODEL_BYTES: usize = 128;

/// Why `model` cannot name a record the program writes, or `None`
/// (ADR-115, D3): blank, longer than [`MAX_PROBE_MODEL_BYTES`] bytes, or
/// holding a control character, which no `--model` value holds and which
/// a format would have to escape beyond its size bound.
pub fn probe_model_problem(model: &str) -> Option<&'static str> {
    if is_blank(model) {
        Some("blank")
    } else if model.len() > MAX_PROBE_MODEL_BYTES {
        Some("longer than 128 bytes")
    } else if model.chars().any(char::is_control) {
        Some("holds a control character")
    } else {
        None
    }
}

/// The check of a probe record the program wrote, against the case's
/// current hidden part and its `base.upstream` (ADR-115, D3), shared by
/// every adapter on read and on write, in this order: the model by
/// [`probe_model_problem`] (`probes.model`); the paths by
/// [`judge_guess`](boneli_domain::judge_guess) against the current truth,
/// a refusal of which names `probes.paths`; then the record's `hit` must
/// be that judgement (`probes.hit`). A record judged against a truth that
/// was edited and built again since is refused, never read under the old
/// judgement: removing or rewriting it is the operator's.
pub fn check_probe_record(
    hidden: &Hidden,
    upstream: Option<&str>,
    probe: &Probe,
) -> Result<(), KeyProblem> {
    if let Some(detail) = probe_model_problem(probe.model()) {
        return Err(problem("probes.model", detail));
    }
    match judgement_problem(hidden.truth(), upstream, probe) {
        Some((field, detail)) => Err(problem(format!("probes.{field}"), detail)),
        None => Ok(()),
    }
}

/// Why `probe`'s `hit` is not what [`judge_guess`] gives for its paths
/// against `truth`, as the field to name and a detail, or `None`: the
/// paths fail the guess rule (`paths`), or the judgement differs (`hit`).
fn judgement_problem(
    truth: &[TruthSpan],
    upstream: Option<&str>,
    probe: &Probe,
) -> Option<(&'static str, &'static str)> {
    match judge_guess(probe.paths(), truth, upstream) {
        Err(_) => Some(("paths", "fails the guess rule")),
        Ok(hit) if hit != probe.hit() => {
            Some(("hit", "not what the paths give against the current truth"))
        }
        Ok(_) => None,
    }
}

/// Why an author's probe record (`[[probe]]`) disagrees with the guess
/// rule against the case's current truth (ADR-115, D3), or `None`: a
/// record with no paths (a model that guessed nothing) must be a miss;
/// any other is judged as a written record is ([`check_probe_record`]),
/// so an author's miss whose paths name a truth path, after the truth was
/// edited or as written, is refused instead of letting the case count.
fn author_probe_problem(
    truth: &[TruthSpan],
    upstream: Option<&str>,
    probe: &Probe,
) -> Option<(&'static str, &'static str)> {
    if probe.paths().is_empty() {
        return probe
            .hit()
            .then_some(("hit", "a record with no paths is a miss"));
    }
    judgement_problem(truth, upstream, probe)
}

impl CaseText {
    /// The description of the parts as an author would write them:
    /// what [`CaseText::assemble`] turns back into the same parts. With an
    /// `upstream`, the hidden part's last canary is the one `assemble`
    /// appended for it when it equals `upstream`, and is left out of
    /// `leakage.canaries`.
    pub fn of(
        visible: &Visible,
        hidden: &Hidden,
        repo: &RepoUrl,
        upstream: Option<&str>,
        commit: &CommitSha,
    ) -> CaseText {
        let (kind, fix_commits, fixed_on) = match hidden.kind() {
            CaseKind::Real { fixed_on, commits } => (
                "real",
                Some(commits.iter().map(|c| String::from(c.as_str())).collect()),
                Some(fixed_on.render()),
            ),
            CaseKind::Injected => ("injected", None, None),
        };
        let ticket = visible.ticket();
        let commit_text = visible.commit();
        let mut canaries = hidden.canaries().to_vec();
        if upstream.is_some() && canaries.last().map(String::as_str) == upstream {
            canaries.pop();
        }
        CaseText {
            id: String::from(visible.id().as_str()),
            set: String::from(name_of(&SETS, hidden.set())),
            category: String::from(name_of(&CATEGORIES, hidden.category())),
            kind: String::from(kind),
            ticket_source: String::from(name_of(&SOURCES, ticket.source)),
            title: ticket.title.clone(),
            body: ticket.body.clone(),
            repository: String::from(repo.as_str()),
            upstream: upstream.map(String::from),
            commit: String::from(commit.as_str()),
            name: commit_text.name.clone(),
            email: commit_text.email.clone(),
            message: commit_text.message.clone(),
            fix_commits,
            fixed_on,
            oracle_path: String::from(hidden.oracle_path()),
            truth: hidden
                .truth()
                .iter()
                .map(|t| TruthText {
                    path: String::from(t.path()),
                    start: t.start(),
                    end: t.end(),
                    label: String::from(t.label()),
                })
                .collect(),
            canaries,
            allow: hidden
                .allow()
                .iter()
                .map(|a| AllowText {
                    class: String::from(class_name(a.class())),
                    text: String::from(a.text()),
                })
                .collect(),
            probes: hidden
                .probes()
                .iter()
                .map(|p| ProbeText {
                    model: String::from(p.model()),
                    probed_on: p.probed_on().render(),
                    paths: p.paths().to_vec(),
                    hit: p.hit(),
                })
                .collect(),
        }
    }

    /// The case's parts, or the first rule the description breaks, in
    /// this order: `id` ([`CaseId::parse`]), `set`, `category`, `kind`,
    /// `ticket.source` (each one of its names), the ticket by
    /// [`Visible::new`] (`ticket.title` blank, then longer than 256 bytes,
    /// then `ticket.md` longer than 65,536 bytes), `base.repository` (not
    /// blank), `base.upstream` (present for a real case), `base.commit`
    /// ([`CommitSha::parse`]); for a real case
    /// `fix_commits` and `fixed_on` present and each fix commit in order a
    /// commit id and `fixed_on` a date, for an injected one both absent;
    /// `truth` at most [`MAX_TRUTH_SPANS`] entries, then at most
    /// [`MAX_TRUTH_PATHS`] distinct paths as written; each `truth` entry in
    /// order ([`TruthSpan::new`]: `path`, then
    /// `lines`, then `label`), each `leakage.allow` entry in order
    /// ([`Allowance::new`]: `class` a name of [`CLASS_NAMES`] and
    /// allowable, then `text`), each `probe` entry in order (`probed_on`,
    /// then [`Probe::new`]: `model`, then each of `paths`); last
    /// [`Hidden::new`] (`fix_commits` not empty, `oracle.path`, then each
    /// listed canary in order, `base.upstream` last, which a real case
    /// always has, so its canaries are never empty), and after all of these
    /// `base.upstream` of [`upstream_form`] where present. `base.upstream`
    /// is held to the listed canaries' rules first, which its form keeps
    /// too. A list's entries are named by their index from 0
    /// (`truth[1].lines`). The base commit's name, email and message have
    /// no rule here (`BuildCase` holds them to `CommitInfo`'s).
    pub fn assemble(&self) -> Result<Assembled, KeyProblem> {
        self.assemble_with(None)
    }

    /// [`CaseText::assemble`] for a case stored under `name`: right after
    /// `id` passes its rule, an `id` that differs from `name` is refused,
    /// naming `id` (ADR-100, D5, `id-matches-directory`).
    pub fn assemble_as(&self, name: &str) -> Result<Assembled, KeyProblem> {
        self.assemble_with(Some(name))
    }

    fn assemble_with(&self, name: Option<&str>) -> Result<Assembled, KeyProblem> {
        let id = CaseId::parse(&self.id).map_err(|e| problem("id", describe(&e)))?;
        if name.is_some_and(|name| name != self.id) {
            return Err(problem(
                "id",
                "differs from the name the case is stored under",
            ));
        }
        let set = value_of(&SETS, &self.set).ok_or(problem("set", "not a, b or c"))?;
        let category = value_of(&CATEGORIES, &self.category).ok_or(problem(
            "category",
            "not code, data, configuration or runtime",
        ))?;
        let real = match self.kind.as_str() {
            "real" => true,
            "injected" => false,
            _ => return Err(problem("kind", "not real or injected")),
        };
        let source = value_of(&SOURCES, &self.ticket_source).ok_or(problem(
            "ticket.source",
            "not github, gitlab, jira or sentry",
        ))?;
        let commit_text = CommitText {
            name: self.name.clone(),
            email: self.email.clone(),
            message: self.message.clone(),
        };
        let visible = Visible::new(
            id,
            source,
            self.title.clone(),
            self.body.clone(),
            commit_text,
        )
        .map_err(|e| {
            let key = if e == CaseError::BodyTooLong {
                "ticket.md"
            } else {
                "ticket.title"
            };
            problem(key, describe(&e))
        })?;
        if is_blank(&self.repository) {
            return Err(problem("base.repository", "blank"));
        }
        let repo = RepoUrl::new(self.repository.clone());
        if real && self.upstream.is_none() {
            return Err(problem("base.upstream", "missing for a real case"));
        }
        let commit = CommitSha::parse(&self.commit)
            .map_err(|_| problem("base.commit", "not a commit id of 40 or 64 hex digits"))?;
        let kind = if real {
            let listed = self
                .fix_commits
                .as_ref()
                .ok_or(problem("fix_commits", "missing for a real case"))?;
            let fixed_on = self
                .fixed_on
                .as_ref()
                .ok_or(problem("fixed_on", "missing for a real case"))?;
            let mut commits = Vec::new();
            for (i, text) in listed.iter().enumerate() {
                let sha = CommitSha::parse(text).map_err(|_| {
                    problem(
                        format!("fix_commits[{i}]"),
                        "not a commit id of 40 or 64 hex digits",
                    )
                })?;
                commits.push(sha);
            }
            let fixed_on = Date::parse(fixed_on).map_err(|e| problem("fixed_on", describe(&e)))?;
            CaseKind::Real { fixed_on, commits }
        } else {
            if self.fix_commits.is_some() {
                return Err(problem("fix_commits", "only a real case has fix commits"));
            }
            if self.fixed_on.is_some() {
                return Err(problem("fixed_on", "only a real case has a fix date"));
            }
            CaseKind::Injected
        };
        if self.truth.len() > MAX_TRUTH_SPANS {
            return Err(problem("truth", "more than 1,000 spans"));
        }
        let paths: BTreeSet<&str> = self.truth.iter().map(|t| t.path.as_str()).collect();
        if paths.len() > MAX_TRUTH_PATHS {
            return Err(problem("truth", "more than 25 distinct paths"));
        }
        let mut truth = Vec::new();
        for (i, t) in self.truth.iter().enumerate() {
            let span = TruthSpan::new(&t.path, t.start, t.end, &t.label).map_err(|e| {
                let field = match e {
                    CaseError::TruthPath(_) => "path",
                    CaseError::BlankTruthLabel => "label",
                    _ => "lines",
                };
                problem(format!("truth[{i}].{field}"), describe(&e))
            })?;
            truth.push(span);
        }
        let mut allow = Vec::new();
        for (i, a) in self.allow.iter().enumerate() {
            let class = value_of(&CLASS_NAMES, &a.class).ok_or(problem(
                format!("leakage.allow[{i}].class"),
                "not the name of a leak class",
            ))?;
            let allowance = Allowance::new(class, &a.text).map_err(|e| {
                let field = if e == CaseError::EmptyAllowance {
                    "text"
                } else {
                    "class"
                };
                problem(format!("leakage.allow[{i}].{field}"), describe(&e))
            })?;
            allow.push(allowance);
        }
        let mut probes = Vec::new();
        for (i, p) in self.probes.iter().enumerate() {
            let day = Date::parse(&p.probed_on)
                .map_err(|e| problem(format!("probe[{i}].probed_on"), describe(&e)))?;
            let probe = Probe::new(&p.model, day, p.paths.clone(), p.hit).map_err(|e| {
                let key = match e {
                    CaseError::ProbePath { index, .. } => format!("probe[{i}].paths[{index}]"),
                    _ => format!("probe[{i}].model"),
                };
                problem(key, describe(&e))
            })?;
            if let Some((field, detail)) =
                author_probe_problem(&truth, self.upstream.as_deref(), &probe)
            {
                return Err(problem(format!("probe[{i}].{field}"), detail));
            }
            probes.push(probe);
        }
        let listed = self.canaries.len();
        let mut canaries = self.canaries.clone();
        canaries.extend(self.upstream.iter().cloned());
        let hidden = Hidden::new(
            set,
            category,
            kind,
            &self.oracle_path,
            truth,
            canaries,
            allow,
            probes,
        )
        .map_err(|e| {
            let key = match e {
                CaseError::NoFixCommit => String::from("fix_commits"),
                CaseError::NoListedCanary => String::from("base.upstream"),
                CaseError::BlankCanary { index }
                | CaseError::CanaryNotPrintable { index }
                | CaseError::CanarySpaceAtEdge { index }
                    if index == listed =>
                {
                    String::from("base.upstream")
                }
                CaseError::BlankCanary { index }
                | CaseError::CanaryNotPrintable { index }
                | CaseError::CanarySpaceAtEdge { index } => {
                    format!("leakage.canaries[{index}]")
                }
                _ => String::from("oracle.path"),
            };
            problem(key, describe(&e))
        })?;
        if self.upstream.as_deref().is_some_and(|u| !upstream_form(u)) {
            return Err(problem("base.upstream", UPSTREAM_FORM));
        }
        Ok(Assembled {
            visible,
            hidden,
            repo,
            upstream: self.upstream.clone(),
            commit,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn sha(digit: char, long: bool) -> String {
        core::iter::repeat_n(digit, if long { 64 } else { 40 }).collect()
    }

    /// A valid real case with two of every list.
    fn text() -> CaseText {
        CaseText {
            id: "case-0001".to_string(),
            set: "a".to_string(),
            category: "code".to_string(),
            kind: "real".to_string(),
            ticket_source: "github".to_string(),
            title: "Total is short by one".to_string(),
            body: "body".to_string(),
            repository: "file:///srv/repo.git".to_string(),
            upstream: Some("acme/widgets".to_string()),
            commit: sha('a', false),
            name: "Ada".to_string(),
            email: "ada@example.invalid".to_string(),
            message: "Base".to_string(),
            fix_commits: Some(vec![sha('b', false), sha('c', true)]),
            fixed_on: Some("2027-01-02".to_string()),
            oracle_path: "test/sum.test.js".to_string(),
            truth: vec![
                TruthText {
                    path: "lib/sum.js".to_string(),
                    start: 1,
                    end: 2,
                    label: "sum".to_string(),
                },
                TruthText {
                    path: "lib/sum.js".to_string(),
                    start: 4,
                    end: 4,
                    label: "total".to_string(),
                },
            ],
            canaries: vec!["Widget cart".to_string(), "Handle the total".to_string()],
            allow: vec![
                AllowText {
                    class: "hex-run".to_string(),
                    text: "1234567".to_string(),
                },
                AllowText {
                    class: "fix-line".to_string(),
                    text: "return total + 1;".to_string(),
                },
            ],
            probes: vec![
                ProbeText {
                    model: "model-a".to_string(),
                    probed_on: "2027-03-01".to_string(),
                    paths: vec!["lib/a.js".to_string(), "lib/sum.js".to_string()],
                    hit: true,
                },
                ProbeText {
                    model: "model-b".to_string(),
                    probed_on: "2027-03-02".to_string(),
                    paths: vec![],
                    hit: false,
                },
            ],
        }
    }

    fn key_of(t: &CaseText) -> Option<String> {
        t.assemble().err().map(|p| p.key)
    }

    type Mutation = fn(&mut CaseText);

    /// One break per rule, in the order `assemble` documents, with the key
    /// it must name.
    fn ordered() -> Vec<(Mutation, &'static str)> {
        vec![
            (|t| t.id = "Bad_Id".to_string(), "id"),
            (|t| t.set = "d".to_string(), "set"),
            (|t| t.category = "ui".to_string(), "category"),
            (|t| t.kind = "fixed".to_string(), "kind"),
            (|t| t.ticket_source = "trac".to_string(), "ticket.source"),
            (|t| t.title = " \t".to_string(), "ticket.title"),
            (|t| t.body = "b".repeat(65_537), "ticket.md"),
            (|t| t.repository = " ".to_string(), "base.repository"),
            (|t| t.upstream = None, "base.upstream"),
            (|t| t.commit = "abc".to_string(), "base.commit"),
            (|t| t.fix_commits = None, "fix_commits"),
            (|t| t.fixed_on = None, "fixed_on"),
            (
                |t| {
                    if let Some(list) = t.fix_commits.as_mut() {
                        list[1] = "xyz".to_string();
                    }
                },
                "fix_commits[1]",
            ),
            (|t| t.fixed_on = Some("2027-02-29".to_string()), "fixed_on"),
            (
                |t| {
                    let span = t.truth[0].clone();
                    t.truth = vec![span; 1_001];
                },
                "truth",
            ),
            (
                |t| {
                    t.truth = (0..26)
                        .map(|i| TruthText {
                            path: format!("lib/f{i}.js"),
                            ..t.truth[0].clone()
                        })
                        .collect();
                },
                "truth",
            ),
            (
                |t| t.truth[0].path = "/lib/sum.js".to_string(),
                "truth[0].path",
            ),
            (|t| t.truth[0].start = 0, "truth[0].lines"),
            (|t| t.truth[0].label = " ".to_string(), "truth[0].label"),
            (|t| t.truth[1].start = 5, "truth[1].lines"),
            (
                |t| t.allow[0].class = "nope".to_string(),
                "leakage.allow[0].class",
            ),
            (|t| t.allow[0].text = String::new(), "leakage.allow[0].text"),
            (
                |t| t.allow[1].class = "canary".to_string(),
                "leakage.allow[1].class",
            ),
            (
                |t| t.probes[0].probed_on = "x".to_string(),
                "probe[0].probed_on",
            ),
            (|t| t.probes[0].model = " ".to_string(), "probe[0].model"),
            (
                |t| t.probes[0].paths[1] = "/x".to_string(),
                "probe[0].paths[1]",
            ),
            (|t| t.probes[0].hit = false, "probe[0].hit"),
            (|t| t.probes[1].model = String::new(), "probe[1].model"),
            (|t| t.probes[1].hit = true, "probe[1].hit"),
            (|t| t.fix_commits = Some(vec![]), "fix_commits"),
            (|t| t.oracle_path = "/x.js".to_string(), "oracle.path"),
            (|t| t.canaries[1] = "  ".to_string(), "leakage.canaries[1]"),
            (
                |t| t.upstream = Some(" acme/widgets".to_string()),
                "base.upstream",
            ),
        ]
    }

    #[test]
    fn valid_text_assembles_and_round_trips() {
        let t = text();
        let parts = t.assemble().expect("assembles");
        assert_eq!(parts.visible.id().as_str(), "case-0001");
        assert_eq!(parts.visible.ticket().key, "case-0001");
        assert_eq!(parts.repo.as_str(), "file:///srv/repo.git");
        assert_eq!(parts.commit.as_str(), sha('a', false));
        let back = CaseText::of(
            &parts.visible,
            &parts.hidden,
            &parts.repo,
            parts.upstream.as_deref(),
            &parts.commit,
        );
        assert_eq!(back, t);
        let mut injected = text();
        injected.kind = "injected".to_string();
        injected.fix_commits = None;
        injected.fixed_on = None;
        injected.canaries = vec![];
        injected.upstream = None;
        injected.set = "c".to_string();
        injected.category = "runtime".to_string();
        injected.ticket_source = "sentry".to_string();
        let parts = injected.assemble().expect("assembles");
        assert_eq!(parts.hidden.kind(), &CaseKind::Injected);
        let back = CaseText::of(
            &parts.visible,
            &parts.hidden,
            &parts.repo,
            parts.upstream.as_deref(),
            &parts.commit,
        );
        assert_eq!(back, injected);
    }

    /// `base.upstream` is the hidden part's last canary, so L10 scans for
    /// it whether or not the author listed it (ADR-100, D4 and D5).
    #[test]
    fn upstream_is_the_last_canary() {
        let parts = text().assemble().expect("assembles");
        assert_eq!(parts.upstream.as_deref(), Some("acme/widgets"));
        assert_eq!(
            parts.hidden.canaries(),
            ["Widget cart", "Handle the total", "acme/widgets"]
        );
        // A real case with no listed canary has the upstream alone.
        let mut bare = text();
        bare.canaries = vec![];
        let parts = bare.assemble().expect("assembles");
        assert_eq!(parts.hidden.canaries(), ["acme/widgets"]);
        let back = CaseText::of(
            &parts.visible,
            &parts.hidden,
            &parts.repo,
            parts.upstream.as_deref(),
            &parts.commit,
        );
        assert_eq!(back, bare);
        // An injected case may name one, and then it is listed too.
        let mut injected = text();
        injected.kind = "injected".to_string();
        injected.fix_commits = None;
        injected.fixed_on = None;
        injected.canaries = vec![];
        let parts = injected.assemble().expect("assembles");
        assert_eq!(parts.hidden.canaries(), ["acme/widgets"]);
        // It is held to a listed canary's rules, by its own key.
        for bad in ["", " ", "acme/widgets ", " acme/widgets", "acme/w\u{e9}"] {
            let mut t = text();
            t.upstream = Some(bad.to_string());
            assert_eq!(key_of(&t).as_deref(), Some("base.upstream"), "{bad:?}");
        }
    }

    /// `base.upstream` is exactly `owner/name` (#16 part 4, review run 2):
    /// each refusal by a value an author could take for a right one, with
    /// the fixed detail and never the value; both ends of each length.
    #[test]
    fn upstream_is_owner_and_name() {
        let refused = |value: &str| {
            let mut t = text();
            t.upstream = Some(value.to_string());
            let problem = t.assemble().expect_err(value);
            assert_eq!(problem.key, "base.upstream", "{value:?}");
            assert_eq!(problem.detail, UPSTREAM_FORM, "{value:?}");
            assert!(!problem.detail.contains("widgets"));
        };
        for bad in [
            "https://github.com/acme/widgets",
            "github.com/acme/widgets",
            "git@github.com:acme/widgets",
            "acme/widgets.git",
            "acme/widgets.GIT",
            "/acme/widgets",
            "acme/widgets/",
            "acme//widgets",
            "group/acme/widgets",
            "widgets",
            "acme/",
            "/widgets",
            "acme/.",
            "acme/..",
            ".acme/widgets",
            "acme./widgets",
            "./widgets",
            "../widgets",
            "github.com/widgets",
            "GitLab.COM/widgets",
            "pages.github.io/widgets",
            "codeberg.org/widgets",
            "acme/wid gets",
            "acme/wid:gets",
            "acme/wid~gets",
            "acme/.git",
        ] {
            refused(bad);
        }
        // Every forge host of the scan, as written, in upper case and at
        // the end of the owner; the second-level name alone passes.
        for host in FORGE_HOSTS {
            refused(&format!("{host}/widgets"));
            refused(&format!("{}/widgets", host.to_ascii_uppercase()));
            refused(&format!("acme.{host}/widgets"));
            // At the start and in the middle of the owner too, whatever
            // follows it.
            refused(&format!("{host}.evil/widgets"));
            refused(&format!("{host}munity/widgets"));
            refused(&format!("acme.{host}.evil/widgets"));
            refused(&format!("acme-{}-x/widgets", host.to_ascii_uppercase()));
            let (second, _) = host.split_once('.').unwrap_or((host, ""));
            assert!(upstream_form(&format!("{second}/widgets")), "{host}");
        }
        // An injected case's upstream is held to the same form.
        let mut injected = text();
        injected.kind = "injected".to_string();
        injected.fix_commits = None;
        injected.fixed_on = None;
        injected.upstream = Some("acme/widgets.git".to_string());
        assert_eq!(key_of(&injected).as_deref(), Some("base.upstream"));
        // What passes.
        for good in [
            "acme/widgets",
            "a/b",
            "A-c_9/w.i-d_g.e.t.s",
            "acme/...",
            "acme/.github",
            "acme/widgets.gi",
            "acme/git",
            "ac.me/widgets",
            "a.b.c/widgets",
            "a..b/widgets",
            "git.example.org/widgets",
            "github/widgets",
        ] {
            assert!(upstream_form(good), "{good:?}");
            let mut t = text();
            t.upstream = Some(good.to_string());
            assert!(t.assemble().is_ok(), "{good:?}");
        }
        // Each component from 1 to 255 bytes, written as numbers so a
        // changed constant is seen (QA of #16 part 4, N14).
        assert_eq!(MAX_UPSTREAM_PART, 255);
        let at = "w".repeat(255);
        let over = "w".repeat(256);
        assert!(upstream_form(&format!("{at}/{at}")));
        refused(&format!("{over}/widgets"));
        assert!(upstream_form(&format!("a{}a/w", ".".repeat(253))));
        refused(&format!("a{}a/w", ".".repeat(254)));
        refused(&format!("acme/{over}"));
        refused("/");
    }

    #[test]
    fn of_leaves_out_only_the_upstream() {
        // `of` leaves out the last canary only when it is the upstream.
        let parts = text().assemble().expect("assembles");
        let other = CaseText::of(
            &parts.visible,
            &parts.hidden,
            &parts.repo,
            Some("acme/gadgets"),
            &parts.commit,
        );
        assert_eq!(
            other.canaries,
            ["Widget cart", "Handle the total", "acme/widgets"]
        );
        // A last canary that only starts with the upstream stays (QA of #16
        // part 4, U4): exact text, not a prefix.
        let mut t = text();
        t.upstream = None;
        t.canaries.push("acme/widgets-extra".to_string());
        t.kind = "injected".to_string();
        t.fix_commits = None;
        t.fixed_on = None;
        let parts = t.assemble().expect("assembles");
        let back = CaseText::of(
            &parts.visible,
            &parts.hidden,
            &parts.repo,
            Some("acme/widgets"),
            &parts.commit,
        );
        assert_eq!(
            back.canaries,
            ["Widget cart", "Handle the total", "acme/widgets-extra"]
        );
    }

    #[test]
    fn every_name_reads_back() {
        for (set, name) in SETS {
            let mut t = text();
            t.set = name.to_string();
            assert_eq!(t.assemble().map(|p| p.hidden.set()), Ok(set));
        }
        for (category, name) in CATEGORIES {
            let mut t = text();
            t.category = name.to_string();
            assert_eq!(t.assemble().map(|p| p.hidden.category()), Ok(category));
        }
        for (source, name) in SOURCES {
            let mut t = text();
            t.ticket_source = name.to_string();
            assert_eq!(t.assemble().map(|p| p.visible.ticket().source), Ok(source));
        }
        let names: alloc::collections::BTreeSet<&str> =
            CLASS_NAMES.iter().map(|(_, n)| *n).collect();
        assert_eq!(names.len(), CLASS_NAMES.len());
        for (class, name) in CLASS_NAMES {
            assert_eq!(class_name(class), name);
            let mut t = text();
            t.allow[1].class = name.to_string();
            let got = t.assemble().map(|p| p.hidden.allow()[1].class());
            if class.allowable() {
                assert_eq!(got, Ok(class), "{name}");
            } else {
                assert_eq!(
                    got.map_err(|p| p.key),
                    Err("leakage.allow[1].class".to_string()),
                    "{name}"
                );
            }
        }
        // Names are exact: letter case and spaces do not pass.
        for (field, bad) in [("set", "A"), ("category", "Code"), ("kind", "Real ")] {
            let mut t = text();
            match field {
                "set" => t.set = bad.to_string(),
                "category" => t.category = bad.to_string(),
                _ => t.kind = bad.to_string(),
            }
            assert_eq!(key_of(&t).as_deref(), Some(field), "{bad:?}");
        }
    }

    #[test]
    fn each_rule_names_its_key() {
        for (k, (mutate, key)) in ordered().into_iter().enumerate() {
            let mut t = text();
            mutate(&mut t);
            assert_eq!(key_of(&t).as_deref(), Some(key), "break {k}");
        }
    }

    /// Every adjacent pair of breaks, both applied: the earlier key is
    /// named, so the documented order holds link by link.
    #[test]
    fn rules_run_in_the_documented_order() {
        let all = ordered();
        for pair in all.windows(2) {
            let mut t = text();
            (pair[1].0)(&mut t);
            (pair[0].0)(&mut t);
            assert_eq!(
                key_of(&t).as_deref(),
                Some(pair[0].1),
                "{} before {}",
                pair[0].1,
                pair[1].1
            );
        }
    }

    #[test]
    fn stored_name_must_be_the_id() {
        let t = text();
        assert!(t.assemble_as("case-0001").is_ok());
        assert_eq!(
            t.assemble_as("case-0002").err(),
            Some(KeyProblem {
                key: "id".to_string(),
                detail: "differs from the name the case is stored under"
            })
        );
        // The id's own rule comes first, and the name is compared before
        // any other key.
        let mut bad = text();
        bad.id = "Bad_Id".to_string();
        for name in ["Bad_Id", "case-0002"] {
            assert_eq!(
                bad.assemble_as(name).err().map(|p| p.detail),
                Some("not 1 to 64 bytes of [a-z0-9-] that start and end with [a-z0-9]"),
                "{name}"
            );
        }
        let mut set = text();
        set.set = "d".to_string();
        assert_eq!(
            set.assemble_as("case-0002").err().map(|p| p.detail),
            Some("differs from the name the case is stored under")
        );
        assert_eq!(
            set.assemble_as("case-0001").err().map(|p| p.key),
            Some("set".to_string())
        );
    }

    #[test]
    fn change_must_match_the_kind() {
        let real = CaseKind::Real {
            fixed_on: Date::parse("2027-01-02").expect("date"),
            commits: vec![],
        };
        let key =
            |kind: &CaseKind, fix, injection| change_problem(kind, fix, injection).map(|p| p.key);
        assert_eq!(key(&real, true, false), None);
        assert_eq!(key(&real, true, true).as_deref(), Some("injection.diff"));
        assert_eq!(key(&real, false, false).as_deref(), Some("fix.diff"));
        assert_eq!(key(&real, false, true).as_deref(), Some("injection.diff"));
        let injected = CaseKind::Injected;
        assert_eq!(key(&injected, false, true), None);
        assert_eq!(key(&injected, true, true).as_deref(), Some("fix.diff"));
        assert_eq!(
            key(&injected, false, false).as_deref(),
            Some("injection.diff")
        );
        assert_eq!(key(&injected, true, false).as_deref(), Some("fix.diff"));
    }

    #[test]
    fn truth_caps_hold_at_their_edges() {
        let mut t = text();
        let span = t.truth[0].clone();
        t.truth = vec![span; 1_000];
        assert!(t.assemble().is_ok());
        let mut t = text();
        t.truth = (0..25)
            .map(|i| TruthText {
                path: format!("lib/f{i}.js"),
                ..t.truth[0].clone()
            })
            .collect();
        // The author's hit names `lib/sum.js`, which these truths lack.
        t.probes.clear();
        assert!(t.assemble().is_ok());
        // Spans past 25 that repeat a path do not count again.
        t.truth.push(t.truth[0].clone());
        assert!(t.assemble().is_ok());
        assert_eq!(MAX_TRUTH_SPANS, 1_000);
        assert_eq!(MAX_TRUTH_PATHS, 25);
        // Over both caps, the span count is named first.
        let mut t = text();
        t.truth = (0..1_001)
            .map(|i| TruthText {
                path: format!("lib/f{}.js", i % 26),
                ..t.truth[0].clone()
            })
            .collect();
        let refused = t.assemble().expect_err("refused");
        assert_eq!(
            (refused.key.as_str(), refused.detail),
            ("truth", "more than 1,000 spans")
        );
        t.truth.truncate(1_000);
        let refused = t.assemble().expect_err("refused");
        assert_eq!(
            (refused.key.as_str(), refused.detail),
            ("truth", "more than 25 distinct paths")
        );
    }

    /// The class names an author writes in `[[leakage.allow]]`, as the
    /// format documents them: a changed name in the table goes red here.
    #[test]
    fn class_names_are_the_documented_ones() {
        let names: Vec<(LeakClass, &str)> = CLASS_NAMES.to_vec();
        assert_eq!(
            names,
            vec![
                (LeakClass::Character, "character"),
                (LeakClass::Url, "url"),
                (LeakClass::ForgeHost, "forge-host"),
                (LeakClass::HostLike, "host-like"),
                (LeakClass::Reference, "reference"),
                (LeakClass::Encoded, "encoded"),
                (LeakClass::HiddenMarkup, "hidden-markup"),
                (LeakClass::HexRun, "hex-run"),
                (LeakClass::KnownCommit, "known-commit"),
                (LeakClass::FixLine, "fix-line"),
                (LeakClass::OraclePath, "oracle-path"),
                (LeakClass::OracleName, "oracle-name"),
                (LeakClass::Canary, "canary"),
            ]
        );
        assert_eq!(class_name(LeakClass::OracleName), "oracle-name");
        assert_eq!(class_name(LeakClass::Reference), "reference");
        let mut t = text();
        t.allow[0].class = String::from("oracle-name");
        assert!(t.assemble().is_ok());
    }

    #[test]
    fn kind_decides_the_fix_keys() {
        let mut t = text();
        t.kind = "injected".to_string();
        t.canaries = vec![];
        t.fixed_on = None;
        assert_eq!(key_of(&t).as_deref(), Some("fix_commits"));
        let mut t = text();
        t.kind = "injected".to_string();
        t.fix_commits = None;
        assert_eq!(key_of(&t).as_deref(), Some("fixed_on"));
        // Both present on an injected case: the commits are named first.
        let mut t = text();
        t.kind = "injected".to_string();
        assert_eq!(key_of(&t).as_deref(), Some("fix_commits"));
    }

    #[test]
    fn domain_rules_map_to_their_keys() {
        let cases: [(Mutation, &str, &str); 12] = [
            (
                |t| t.title = "t".repeat(257),
                "ticket.title",
                "longer than 256 bytes",
            ),
            (
                |t| t.truth[1].end = 3,
                "truth[1].lines",
                "ends before it starts",
            ),
            (
                |t| t.oracle_path = "a\u{e9}.js".to_string(),
                "oracle.path",
                "holds a byte outside printable ASCII",
            ),
            (
                |t| t.oracle_path = "a /b.js".to_string(),
                "oracle.path",
                "a component starts or ends with a space",
            ),
            (
                |t| t.oracle_path = "a  b/c.js".to_string(),
                "oracle.path",
                "a component holds a run of two or more spaces",
            ),
            (
                |t| t.canaries[1] = "a\tb".to_string(),
                "leakage.canaries[1]",
                "holds a byte outside printable ASCII",
            ),
            (
                |t| t.canaries[1] = " ab".to_string(),
                "leakage.canaries[1]",
                "starts or ends with a space",
            ),
            (
                |t| t.probes[1].paths = vec!["ok.js".to_string(), "a//b".to_string()],
                "probe[1].paths[1]",
                "fails the citation path rule",
            ),
            (
                |t| t.probes[0].hit = false,
                "probe[0].hit",
                "not what the paths give against the current truth",
            ),
            (
                |t| t.probes[0].paths = vec!["**lib/sum.js**".to_string()],
                "probe[0].paths",
                "fails the guess rule",
            ),
            (
                |t| t.probes[1].hit = true,
                "probe[1].hit",
                "a record with no paths is a miss",
            ),
            (
                |t| t.fixed_on = Some("2027-13-01".to_string()),
                "fixed_on",
                "not a YYYY-MM-DD date of the Gregorian calendar",
            ),
        ];
        for (mutate, key, detail) in cases {
            let mut t = text();
            mutate(&mut t);
            assert_eq!(
                t.assemble().err(),
                Some(KeyProblem {
                    key: key.to_string(),
                    detail
                })
            );
        }
        // The edges of the ticket bounds pass.
        let mut t = text();
        t.title = "t".repeat(256);
        t.body = "b".repeat(65_536);
        assert!(t.assemble().is_ok());
        // Name, email and message carry no rule here.
        let mut t = text();
        t.name = String::new();
        t.email = String::new();
        t.message = String::new();
        assert!(t.assemble().is_ok());
    }

    #[test]
    fn errors_display_case_and_key_only() {
        let id = CaseId::parse("case-0001").expect("id");
        let shown = [
            CasesError::UnknownId(id.clone()).to_string(),
            CasesError::Invalid {
                case: "case-0001".to_string(),
                key: "oracle.path".to_string(),
                detail: "blank".to_string(),
            }
            .to_string(),
            CasesError::Invalid {
                case: String::new(),
                key: "root".to_string(),
                detail: "more than 10,000 entries".to_string(),
            }
            .to_string(),
            CasesError::Stale(id.clone()).to_string(),
            CasesError::AlreadyBuilt(id).to_string(),
            CasesError::Storage {
                case: String::new(),
                key: "ticket.md".to_string(),
                detail: "permission denied".to_string(),
            }
            .to_string(),
        ];
        assert_eq!(
            shown,
            [
                "case case-0001: no such case",
                "case case-0001: oracle.path: blank",
                "case set: root: more than 10,000 entries",
                "case case-0001: a source changed since the build record was written",
                "case case-0001: already has a build record",
                "case set: ticket.md: storage failed: permission denied",
            ]
        );
    }
}
