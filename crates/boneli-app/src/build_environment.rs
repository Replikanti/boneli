//! The `BuildEnvironment` use case (ADR-072, D9; `docs/ARCHITECTURE.md`,
//! "Environment and data").

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;

use boneli_domain::build_judge::{
    CrashCodes, GUARD_FORCED_EXIT, GUARD_HELD_NO_FILE, GUARD_LINE_HEAD, GUARD_SENTENCE_HEAD,
    GUARD_SENTENCE_TAIL, GuardArm, GuardLine, PLANT_CRASH, PLANT_CRAWLER, PLANT_FAIL, PLANT_FLAKY,
    PLANT_GUARD_SUITE, PLANT_IDLE, PLANT_LATE, PLANT_PASS, PLANT_SNAPSHOT, PLANT_TODO,
    PLANT_UNHANDLED, PLANT_WORKER, REQUIRED_GUARD,
};
use boneli_domain::values::is_blank;
use boneli_domain::{
    AttemptFeedback, AttemptRefusal, Build, BuildBudget, BuildCommand, BuildEvent, BuildEventKind,
    BuildId, BuildOutcome, BuildSource, BuildStage, Change, CheckVerdict, CodeCheck, CommitSha,
    DeclaredCheck, DomainError, EgressSummary, EntryKind, EvidenceRef, ExemptionRecord, GREEN_RUNS,
    JudgeRule, PlantCase, PlantObservation, PlantPod, PlantRun, PlantSelection, PlantedOutcome,
    ProbeObservation, ProbePod, ProbeRun, Proposal, RunId, SuitePlan, Transcript, TrialResult,
    TrialStep, Usage,
};

use crate::build_bounds::{
    MAX_BUILD_NAME_BYTES, MAX_BUILD_SUITES, MAX_EGRESS_HOSTS, MAX_EVIDENCE_REF_BYTES,
    MAX_EXEMPTION_FIELD_BYTES, MAX_EXEMPTIONS, MAX_HOST_BYTES, cut_name, logged_plans,
    logged_plant_run, logged_refused, plan_is_over, plant_detail, probe_text, voided_detail,
};
use crate::build_store::{BuildStart, BuildStore};
use crate::check_probe::{Place as ProbePlace, candidates, places, planted};
use crate::clock::Clock;
use crate::egress::{Egress, EgressSession};
use crate::environment::{
    COUNTED_CASES, COUNTED_DEPTHS, COUNTED_IMPORTED, COUNTED_LOAD, COUNTED_SUITES,
    EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, GUARD_FILES, GUARD_LINK,
    GuardTemplates, PLANT_TOKEN_MARK, PlantTemplates, ReportNames, counted_mark, counted_word,
    finds_by_default, haste_lists, padded_restart, plant_token, test_name_problem,
};
use crate::evidence::{Evidence, EvidenceError};
use crate::git::{CheckoutId, Git, RepoUrl, TreeFiles};
use crate::ids::Ids;
use crate::image::ImageOrigin;
use crate::job::{cap_detail, cap_text};
use crate::path::{RelativePath, TreePath};
use crate::replica::{
    Adoption, CaseFailure, CaseOutcome, CheckCommand, PreparedId, ProbeFile, ProbedChecks, Replica,
    ReplicaConfig, ReplicaError, ReplicaPodId, Selection, SuiteInfo, TestCase, TestReport,
    plant_problem,
};
use crate::sandbox::{ExitStatus, Phase, WorkspaceBytes};
use crate::store::StoreError;
use crate::tally::{MAX_TALLY_LINE_BYTES, Tally, TallyRecord, TallySession};

/// The ports one build drives.
pub struct BuildEnvironment<'a> {
    /// Proposes configurations.
    pub agent: &'a dyn EnvironmentAgent,
    /// Checks, prepares, opens and runs them.
    pub replica: &'a dyn Replica,
    /// The commit, and the workspace compared with it.
    pub git: &'a dyn Git,
    /// The prepare's egress sessions.
    pub egress: &'a dyn Egress,
    /// Counts the planted cases' executions in pod P1 (D12).
    pub tally: &'a dyn Tally,
    /// The build logs.
    pub builds: &'a dyn BuildStore,
    /// Configurations and egress logs.
    pub evidence: &'a dyn Evidence,
    /// Measures each step's duration.
    pub clock: &'a dyn Clock,
    /// Issues the build's id and the plant tokens' ids.
    pub ids: &'a dyn Ids,
}

/// The plant templates of one runner a suite plan may name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerPlants {
    /// The runner's name.
    pub name: String,
    /// The P1 file.
    pub pass_fail: String,
    /// The block every counted run puts at the end of each repository
    /// test file, with the names of [`COUNTED_CASES`] as placeholders
    /// (ADR-072, D13).
    pub counted: String,
    /// The P2 file.
    pub unhandled: String,
    /// The file names the runner finds tests in by default (ADR-072, D13;
    /// [`crate::test_name_matches`]).
    pub tests: Vec<String>,
    /// Whether those names take names and directories that start with a
    /// `.` (ADR-096, D6).
    pub dot_names: bool,
    /// Whether the runner takes a symlink or a gitlink with one of those
    /// names as a test file (ADR-096, D6; [`crate::PlantTemplates::links`]).
    pub links: bool,
    /// Whether the runner crawls with jest's haste map (ADR-096, D6;
    /// [`crate::haste_lists`]).
    pub haste: bool,
    /// How the runner's report names a case (ADR-096, D6).
    pub names: ReportNames,
    /// The files of pod P3, for a runner whose configurations must prove
    /// a guard by known answers (ADR-105); `None` opens no P3.
    pub guard: Option<GuardPlants>,
}

/// The six files of pod P3 (ADR-105), in the order of [`GUARD_FILES`]:
/// the guard file, the crash, idle, late and restart plants, and the
/// keeper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardPlants {
    /// Each file's text.
    pub files: [String; 6],
}

impl From<GuardTemplates> for GuardPlants {
    /// The templates as P3 plants them, the restart plant padded
    /// ([`padded_restart`]).
    fn from(t: GuardTemplates) -> GuardPlants {
        GuardPlants {
            files: [
                String::from(t.guard),
                String::from(t.crash),
                String::from(t.idle),
                String::from(t.late),
                padded_restart(t.restart),
                String::from(t.keeper),
            ],
        }
    }
}

impl RunnerPlants {
    /// Whether the runner finds the workspace path `path` by its default
    /// discovery ([`finds_by_default`]).
    fn finds(&self, path: &str) -> bool {
        finds_by_default(&self.tests, self.dot_names, self.haste, path)
    }

    /// Whether the runner's crawl lists `path` at all, whatever names its
    /// configuration routes: a runner on jest's haste map lists no path
    /// [`haste_lists`] refuses (ADR-096, D6).
    fn lists(&self, path: &str) -> bool {
        !self.haste || haste_lists(path)
    }
}

impl From<PlantTemplates> for RunnerPlants {
    fn from(templates: PlantTemplates) -> RunnerPlants {
        RunnerPlants {
            name: String::from(templates.runner),
            pass_fail: String::from(templates.pass_fail),
            counted: String::from(templates.counted),
            unhandled: String::from(templates.unhandled),
            tests: templates.tests.iter().map(|t| String::from(*t)).collect(),
            dot_names: templates.dot_names,
            links: templates.links,
            haste: templates.haste,
            names: templates.names,
            guard: templates.guard.map(GuardPlants::from),
        }
    }
}

/// Where a build's configuration comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The environment agent proposes it.
    Agent,
    /// The operator wrote it.
    Operator(ReplicaConfig),
}

/// One build to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRequest {
    /// The repository.
    pub repo: RepoUrl,
    /// The commit.
    pub commit: CommitSha,
    /// The configuration's source.
    pub source: Source,
    /// The build's limits.
    pub budget: BuildBudget,
    /// The runners a suite plan may name.
    pub runners: Vec<RunnerPlants>,
}

/// A finished build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildReport {
    /// The build, in `BuildStage::Done`.
    pub build: Build,
    /// Every command the build emitted, in order.
    pub commands: Vec<BuildCommand>,
    /// The configuration of a `Ready` build.
    pub config: Option<ReplicaConfig>,
    /// Each code check the adopted configuration of an agent's `Ready`
    /// build was proposed with, lint first: the agent declared it, and
    /// the report shows its command and configuration paths with what the
    /// probe kept of it (ADR-080, D6). Empty for every other build.
    pub checks: Vec<AgentCheck>,
    /// What could not be cleaned up after the build ended.
    pub cleanup: Vec<String>,
}

/// A code check an agent declared, as a build's report shows it (ADR-080,
/// D6): its command as the configuration states it and the probe's
/// verdict. A `Kept` check is in the adopted configuration; a
/// `NotConfigured` one was dropped from it, so the fix gate reports it
/// `NotConfigured`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCheck {
    /// The command, as declared.
    pub command: CheckCommand,
    /// What the probe kept of it.
    pub verdict: CheckVerdict,
}

/// Why `BuildEnvironment` returned without a finished build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildEnvironmentError {
    /// The request is refused before anything ran.
    Request {
        /// Why.
        detail: String,
    },
    /// Storing the operator's configuration failed before the build began.
    Evidence(EvidenceError),
    /// The build rejected an event.
    Domain(DomainError),
    /// The build store failed.
    Store(StoreError),
    /// The build store cannot hold an event within its limits
    /// (`StoreError::Unwritable`): an event over the bounds of ADR-072
    /// D10, which every event the builder makes is within, so only a
    /// bound missed in the builder or a store with smaller limits reaches
    /// it. Nothing of the event was written.
    Unwritable {
        /// The event's kind; `Requested` for the log's header.
        event: BuildEventKind,
        /// Which limit, as the store reports it.
        detail: String,
    },
    /// No command is left, but the build waits for this event kind.
    Stalled(BuildEventKind),
    /// The build ended in `error` and left layers it could not release,
    /// one line each, as `BuildReport::cleanup` would list them (review
    /// run 2 of #268).
    Leaked {
        /// Why the build returned without a report.
        error: Box<BuildEnvironmentError>,
        /// What it could not clean up.
        cleanup: Vec<String>,
    },
}

impl fmt::Display for BuildEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildEnvironmentError::Request { detail } => {
                write!(f, "the build request is refused: {detail}")
            }
            BuildEnvironmentError::Evidence(error) => {
                write!(f, "storing the operator's configuration failed: {error}")
            }
            BuildEnvironmentError::Domain(error) => {
                write!(f, "the build rejected the input: {error}")
            }
            BuildEnvironmentError::Store(error) => write!(f, "the build store failed: {error}"),
            BuildEnvironmentError::Unwritable { event, detail } => write!(
                f,
                "the build store cannot hold the {event:?} event within its limits: {detail}"
            ),
            BuildEnvironmentError::Stalled(kind) => {
                write!(
                    f,
                    "the build waits for {kind:?} with no command left to run"
                )
            }
            BuildEnvironmentError::Leaked { error, cleanup } => {
                write!(
                    f,
                    "{error}; and the build left behind: {}",
                    cleanup.join("; ")
                )
            }
        }
    }
}

impl core::error::Error for BuildEnvironmentError {}

/// The planted files of one suite: where the plant file goes, the
/// directory its tokens go in, its name, and the runner's templates.
struct PlantSpot<'r> {
    suite: String,
    file: RelativePath,
    dir: String,
    name: String,
    runner: &'r RunnerPlants,
}

/// A place a suite's P1 and P2 files can go (ADR-072, D13): the
/// directory of a repository test file the suite's suffixes route, and
/// the suffix that routed it, so the plant file `boneli-plant<suffix>`
/// sits beside the repository's own tests and carries their suffix.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    dir: String,
    suffix: String,
}

impl Place {
    fn name(&self) -> String {
        format!("boneli-plant{}", self.suffix)
    }
}

/// The tally words of one execution of a counted file, in the order the
/// judge counts them: [`COUNTED_LOAD`], then each counted case's.
const COUNTED_WORDS: [&str; 8] = [
    COUNTED_LOAD,
    "pass",
    "flaky",
    "assertion",
    "uncaught",
    "timeout",
    "slow",
    "hook",
];

/// The most repository test files one counted run puts its cases into
/// (ADR-072, D13): ⌊4,096 / 8⌋ = 512, so the eight tally lines of one
/// execution of every file (its load and its seven cases) fit
/// [`crate::tally::MAX_TALLY_LINES`], and every file a sound command runs
/// is counted. A doubled execution overflows the record, which then
/// proves no count and refuses the run.
pub const MAX_COUNTED_FILES: usize = crate::tally::MAX_TALLY_LINES / COUNTED_WORDS.len();

/// The words a counted case's or suite's name is made of (ADR-072, D13):
/// words of the names tests are given, none of them `boneli` or `plant`,
/// so a generated name has no word or prefix that tells it from a
/// repository test's.
const NAME_WORDS: [&str; 64] = [
    "accepts", "adds", "after", "applies", "before", "builds", "cached", "calls", "change",
    "checks", "clears", "config", "creates", "default", "deletes", "empty", "event", "field",
    "first", "handles", "header", "input", "items", "keeps", "large", "list", "loads", "maps",
    "merges", "missing", "nested", "null", "option", "order", "output", "parses", "path", "query",
    "reads", "rejects", "removes", "renders", "request", "resets", "response", "returns", "saves",
    "second", "sends", "session", "sorts", "state", "string", "throws", "update", "user", "valid",
    "value", "when", "with", "writes", "zero", "limit", "format",
];

/// The index of the hook case in [`COUNTED_CASES`], whose suite is the
/// last of [`COUNTED_SUITES`].
const HOOK: usize = 6;

/// One test file's counted block in one run (ADR-072, D13).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Layout {
    /// Its cases' names, in the order of [`COUNTED_CASES`].
    names: Vec<String>,
    /// Its suites' names, in the order of [`COUNTED_SUITES`].
    suites: Vec<String>,
    /// Each case's depth below the suites, in the order of
    /// [`COUNTED_CASES`]: a case at depth `d` stands in the first `d`
    /// suites, the hook case in the first `d - 1` and its own.
    depths: [u8; 7],
}

impl Layout {
    /// Each case's name as a runner whose report names a case by the
    /// suites above it and its own (`names`, [`ReportNames::of`]) reports
    /// it: vitest's `a > b > name` ([`ReportNames::Joined`]), jest-junit's
    /// `a b name` and ` name` at the top level ([`ReportNames::Spaced`],
    /// ADR-096 D6), in the order of [`COUNTED_CASES`].
    fn full(&self, names: ReportNames) -> Vec<String> {
        self.names
            .iter()
            .enumerate()
            .map(|(k, name)| {
                let depth = usize::from(self.depths.get(k).copied().unwrap_or(0));
                let parts: Vec<&str> = if k == HOOK {
                    self.suites
                        .iter()
                        .take(depth.saturating_sub(1))
                        .chain(self.suites.get(HOOK_SUITE))
                        .map(String::as_str)
                        .collect()
                } else {
                    self.suites.iter().take(depth).map(String::as_str).collect()
                };
                names.of(&parts, name)
            })
            .collect()
    }
}

impl Layout {
    /// Its suites' names as a report may give a case named after a suite:
    /// each bare, then each joined with the suites above it (`a > b`), the
    /// hook suite under the first `d - 1` suites its case stands in.
    /// Node 22's `junit` reporter writes an empty suite as a passed case of
    /// its bare name, and the innermost suite is empty when no case but
    /// the hook case reaches its depth (review run 1 of #276, finding 1).
    fn suite_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.suites.clone();
        let nested = self.suites.len().min(HOOK_SUITE);
        for k in 1..nested {
            let chain: Vec<&str> = self.suites[..=k].iter().map(String::as_str).collect();
            out.push(chain.join(" > "));
        }
        let hook = usize::from(self.depths.get(HOOK).copied().unwrap_or(0));
        if hook > 1
            && let Some(own) = self.suites.get(HOOK_SUITE)
        {
            let mut chain: Vec<&str> = self
                .suites
                .iter()
                .take(hook - 1)
                .map(String::as_str)
                .collect();
            chain.push(own);
            out.push(chain.join(" > "));
        }
        out
    }
}

/// The index of the hook case's own suite in [`COUNTED_SUITES`].
const HOOK_SUITE: usize = 3;

/// The counted block of test file number `file` in the run of the fresh
/// id `unique` (ADR-072, D13). Its seven case names and four suite names
/// are five to seven words of [`NAME_WORDS`] each, picked by FNV-1a of
/// the run's id, the file's number, the name's number and a salt, and
/// never a name `used` holds already, which the call adds them to. Its
/// depths put the hook case at 1 to 3, the other five failing cases in a
/// shuffled order on the three depths from 0 to 3 the hook case leaves
/// and two at random, and the pass case at random, all picked the same
/// way. So every depth from 0 to 3 holds a failing case of every file
/// (review run 3 of #273, finding 2), no two files of a run share a name,
/// and a later run's names and depths are unknown before it.
fn counted_layout(unique: &str, file: usize, used: &mut BTreeSet<String>) -> Layout {
    let file = file.to_le_bytes();
    let mut names = Vec::with_capacity(COUNTED_CASES.len() + COUNTED_SUITES.len());
    for k in 0..COUNTED_CASES.len() + COUNTED_SUITES.len() {
        let k = k.to_le_bytes();
        for salt in 0_u64.. {
            let salt = salt.to_le_bytes();
            let hash = fnv(&[b"counted name", unique.as_bytes(), &file, &k, &salt]);
            let count = 5 + usize::try_from(hash % 3).unwrap_or(0);
            let words: Vec<&str> = (0..count)
                .map(|w| {
                    let bits = (hash >> (8 + 6 * w)) & 63;
                    NAME_WORDS[usize::try_from(bits).unwrap_or(0)]
                })
                .collect();
            let name = words.join(" ");
            if used.insert(name.clone()) {
                names.push(name);
                break;
            }
        }
    }
    let suites = names.split_off(COUNTED_CASES.len());
    // The high half of the hash: FNV-1a's low bits depend only on the
    // low bits of the bytes hashed, so a remainder by 4 would repeat
    // between runs whose ids differ in their high bits only.
    let depth = |what: &[u8], n: u64| {
        let hash = fnv(&[b"counted depth", unique.as_bytes(), &file, what]) >> 32;
        u8::try_from(hash % n).unwrap_or(0)
    };
    let hook = 1 + depth(b"hook", 3);
    let left: Vec<u8> = (0..4).filter(|d| *d != hook).collect();
    let mut order: Vec<usize> = (1..HOOK).collect();
    for i in (1..order.len()).rev() {
        let j = usize::from(depth(
            &[b's', u8::try_from(i).unwrap_or(0)],
            u64::try_from(i + 1).unwrap_or(1),
        ));
        order.swap(i, j);
    }
    let mut depths = [0_u8; 7];
    depths[HOOK] = hook;
    for (slot, case) in order.into_iter().enumerate() {
        depths[case] = match left.get(slot) {
            Some(d) => *d,
            None => depth(&[b'd', u8::try_from(case).unwrap_or(0)], 4),
        };
    }
    depths[0] = depth(b"pass", 4);
    Layout {
        names,
        suites,
        depths,
    }
}

/// The entries of `others` (ADR-072, D13) that a runner would run and no
/// counted block can reach, by their paths read as UTF-8 with a
/// replacement character for what is not: those a plan's runner finds by
/// its default names, then those only the configuration's suffixes route
/// to a suite whose runner lists them; never one under `node_modules`. A
/// symlink, a gitlink or a file at a path the citation rule refuses is
/// such an entry: Node 22 runs a symlinked or a backslash-named test file
/// by its default names (review run 3 of #273, finding 3). An entry of
/// `links` (a symlink or a gitlink) counts only for a runner that runs
/// one; jest's haste map takes regular files only (ADR-096, D6).
fn unreachable_test_files(
    others: &[TreePath],
    links: &[TreePath],
    suites: &[SuiteInfo],
    per_suite: &[&RunnerPlants],
    by_plan: &[&RunnerPlants],
) -> (Vec<String>, Vec<String>) {
    let mut named = Vec::new();
    let mut routed = Vec::new();
    for other in others {
        let path = String::from_utf8_lossy(other.as_bytes()).into_owned();
        if path.split('/').any(|c| c == "node_modules") {
            continue;
        }
        let link = links.contains(other);
        let runs = |r: &RunnerPlants| (r.links || !link) && r.lists(&path);
        let name = path
            .rsplit_once('/')
            .map_or(path.as_str(), |(_, name)| name);
        if by_plan.iter().any(|r| runs(r) && r.finds(&path)) {
            named.push(path);
        } else if route(name, suites)
            .and_then(|(k, _)| per_suite.get(k))
            .is_some_and(|r| runs(r))
        {
            routed.push(path);
        }
    }
    (named, routed)
}

/// The counted block of `template` with its placeholders replaced
/// (ADR-072, D13): [`COUNTED_DEPTHS`] by the layout's depths as a
/// JavaScript array, then each placeholder name by the layout's name, the
/// longest placeholder first, since `boneli plant flaky` begins the five
/// longer ones.
fn named_block(template: &str, layout: &Layout) -> String {
    let depths: Vec<String> = layout.depths.iter().map(ToString::to_string).collect();
    let mut text = template.replace(COUNTED_DEPTHS, &format!("[{}]", depths.join(", ")));
    let mut names: Vec<(&str, &String)> = COUNTED_CASES
        .iter()
        .copied()
        .zip(&layout.names)
        .chain(COUNTED_SUITES.iter().copied().zip(&layout.suites))
        .collect();
    names.sort_by_key(|(placeholder, _)| core::cmp::Reverse(placeholder.len()));
    for (placeholder, name) in names {
        text = text.replace(placeholder, name);
    }
    text
}

/// The places of each suite whose counted cases ran in a trial, by suite
/// name.
type Covered = Vec<(String, Vec<Place>)>;

/// A counted run's plan: the configuration's suites, the test files that
/// carry counted cases, and the files [`Git::with_files`] writes into the
/// commit for the run: each test file with its block at the end, then
/// the tokens.
type Planned = (Vec<SuiteInfo>, Vec<Counted>, Vec<(RelativePath, Vec<u8>)>);

/// One repository test file of a counted run and what its execution
/// leaves.
struct Counted {
    /// The suite whose suffix routes the file and the place it gives P1
    /// and P2; `None` for a file only a runner's default names find, or
    /// whose plant file would be a file of the commit or route elsewhere.
    place: Option<(usize, Place)>,
    /// The suite whose suffix routes the file, whatever its place; `None`
    /// for a file only a runner's default names find.
    routed: Option<usize>,
    file: RelativePath,
    /// Its counted cases' names in this run, in the order of
    /// [`COUNTED_CASES`].
    names: Vec<String>,
    /// The same names as a runner that joins suite names reports them
    /// ([`Layout::full`]); `node:test`'s `junit` reporter gives a case its
    /// own name only, which [`Counted::names`] holds.
    full: Vec<String>,
    /// The directory it and its tokens are in.
    dir: String,
    /// Its tokens' names, one per suite of the configuration in its order
    /// ([`counted_tokens`], #303); none in the prepare's workspace.
    tokens: Vec<String>,
    /// Their workspace paths, in the same order.
    token_paths: Vec<RelativePath>,
    /// Its suites' names, bare and joined ([`Layout::suite_names`]): a
    /// case a report names after one is the block's, never the
    /// repository's.
    suites: Vec<String>,
}

impl Counted {
    /// Whether a report's case named `name` is its counted case `k`, by
    /// the case's own name or its full name.
    fn is_case(&self, k: usize, name: &str) -> bool {
        self.names.get(k).is_some_and(|n| n == name) || self.full.get(k).is_some_and(|n| n == name)
    }

    /// The workspace path of the mark its case of tally word `word`
    /// leaves in the suite at `suite`, under that suite's token.
    fn mark(&self, suite: usize, word: &str) -> String {
        let token = self.tokens.get(suite).map_or("", String::as_str);
        joined(&self.dir, &counted_mark(token, word))
    }
}

/// The tokens of the `n`-th test file of counted run `run` (#303,
/// ADR-082 D1), named `name`: one per suite, in the configuration's
/// order, the `k`-th from `ids[k]` as `<name>-run-<run>-<kk>-<id>-<n>`.
/// The suite's index comes first, in two digits (at most
/// [`MAX_BUILD_SUITES`] = 16 suites), so the tokens beside one file sort
/// in suite order whatever their ids, and the block, which takes the
/// newest name, takes the token of the suite that runs it. Every token's
/// longest tally line, `<token> assertion`, must reach the runner whole
/// (D12); a token that does not fails the job, naming `file`.
fn counted_tokens(
    file: &str,
    name: &str,
    run: u32,
    ids: &[String],
    n: usize,
) -> Result<Vec<String>, String> {
    let mut tokens = Vec::with_capacity(ids.len());
    for (k, id) in ids.iter().enumerate() {
        // The tally line carries the token's name only, so the file's
        // number in the run tells two files of one name in two
        // directories apart.
        let Some(token) = plant_token(name, run, &format!("{k:02}-{id}-{n}")) else {
            return Err(format!(
                "no token name for the test file {file:?} in run {run}"
            ));
        };
        let longest = token.len() + 1 + "assertion".len();
        if longest > MAX_TALLY_LINE_BYTES {
            return Err(format!(
                "the test file {file:?} makes a {longest}-byte tally line, over the \
                 {MAX_TALLY_LINE_BYTES}-byte tally line bound"
            ));
        }
        tokens.push(token);
    }
    Ok(tokens)
}

/// Every token of a counted run, with the test file (its index in
/// `counted`) and the suite (its index in the configuration) it counts
/// (#303, ADR-082 D2).
fn token_cells(counted: &[Counted]) -> BTreeMap<&str, (usize, usize)> {
    counted
        .iter()
        .enumerate()
        .flat_map(|(i, c)| {
            c.tokens
                .iter()
                .enumerate()
                .map(move |(k, token)| (token.as_str(), (i, k)))
        })
        .collect()
}

/// The places of each suite whose counted cases ran there (#303, ADR-082
/// D3): a file routed to suite `k` whose cases ran in suite `k`, not in
/// another suite only, by suite name.
fn covered_of(suites: &[SuiteInfo], counted: &[Counted], ran: &[(usize, usize)]) -> Covered {
    suites
        .iter()
        .enumerate()
        .map(|(k, info)| {
            let mut places: Vec<Place> = ran
                .iter()
                .filter(|(_, suite)| *suite == k)
                .filter_map(|(i, _)| counted.get(*i)?.place.as_ref())
                .filter(|(suite, _)| *suite == k)
                .map(|(_, place)| place.clone())
                .collect();
            places.sort();
            places.dedup();
            (info.name.clone(), places)
        })
        .collect()
}

/// The pairs of suites a counted run saw overlap (#303, ADR-082 D3): a
/// suite `u` ran a file routed to another suite `t`, as `(min, max)` of
/// their indices.
fn overlap_of(counted: &[Counted], ran: &[(usize, usize)]) -> BTreeSet<(usize, usize)> {
    ran.iter()
        .filter_map(|(i, u)| {
            let t = counted.get(*i)?.routed?;
            (t != *u).then_some(((*u).min(t), (*u).max(t)))
        })
        .collect()
}

/// The plant groups of `n` suites (#303, ADR-082 D3): first fit in suite
/// order, a suite joining the first group none of whose suites shares an
/// edge with it, in either direction, else a group of its own. Each group
/// gets its own P1 and P2 pods, so no suite's plant run meets a plant file
/// of a suite that overlaps it.
fn plant_groups(n: usize, edges: &BTreeSet<(usize, usize)>) -> Vec<Vec<usize>> {
    let apart = |a: usize, b: usize| !edges.contains(&(a, b)) && !edges.contains(&(b, a));
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for k in 0..n {
        match groups
            .iter_mut()
            .find(|group| group.iter().all(|m| apart(*m, k)))
        {
            Some(group) => group.push(k),
            None => groups.push(vec![k]),
        }
    }
    groups
}

/// Integrity B for the tokens planted between suites (#303, ADR-082 D1):
/// each must be in the workspace after the run as the runner planted it,
/// an added empty regular file. A token removed, rewritten or made
/// anything else is counted, never named. It reads the workspace after
/// the last suite only: a token hidden and put back inside one suite
/// passes it, which takes a command that recognizes the tokens (ADR-082
/// D2, ADR-072's residual 1).
fn later_tokens_problem(counted: &[Counted], changes: &[Change]) -> Option<String> {
    let planted = |path: &RelativePath| {
        changes.iter().any(|c| {
            c.path == path.as_str()
                && c.before.is_none()
                && c.after
                    .as_ref()
                    .is_some_and(|e| e.kind == EntryKind::File && e.data.is_empty())
        })
    };
    let lost = counted
        .iter()
        .flat_map(|c| c.token_paths.iter().skip(1))
        .filter(|path| !planted(path))
        .count();
    (lost > 0).then(|| {
        format!(
            "after the suites ran the workspace no longer holds {lost} of the runner's own \
             files as the runner planted them"
        )
    })
}

/// `detail` with every token of `counted` replaced, longest first, and
/// how many were, so a detail never carries a token's name (D13).
fn hide_tokens(detail: &str, counted: &[Counted]) -> String {
    let mut tokens: Vec<&str> = counted
        .iter()
        .flat_map(|c| c.tokens.iter().map(String::as_str))
        .filter(|t| detail.contains(*t))
        .collect();
    tokens.sort_by_key(|t| core::cmp::Reverse(t.len()));
    let mut out = String::from(detail);
    for token in &tokens {
        out = out.replace(token, "<runner's own file>");
    }
    if !tokens.is_empty() {
        let _ = write!(out, " ({} of the runner's own files)", tokens.len());
    }
    out
}

/// FNV-1a over `parts`, each closed by a 0xff byte: the pick of a place by
/// a fresh id, the same on every replay (ADR-004, D5).
pub(crate) fn fnv(parts: &[&[u8]]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.iter().chain(&[0xff]) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// The index `fnv(parts) mod n`, for `n` > 0.
pub(crate) fn pick(parts: &[&[u8]], n: usize) -> usize {
    let n64 = u64::try_from(n).unwrap_or(u64::MAX).max(1);
    usize::try_from(fnv(parts) % n64).unwrap_or(0)
}

/// The suite a file name goes to and the suffix that sends it there: the
/// first suite with a suffix it ends with, as the format routes test files
/// (ADR-058, D7).
pub(crate) fn route<'s>(name: &str, suites: &'s [SuiteInfo]) -> Option<(usize, &'s String)> {
    suites.iter().enumerate().find_map(|(k, s)| {
        s.suffixes
            .iter()
            .find(|x| name.ends_with(x.as_str()))
            .map(|x| (k, x))
    })
}

/// A repository test file of the commit (ADR-072, D13): the runner whose
/// counted block goes into it, and its suite and place when the
/// configuration routes it.
struct TestFile<'r> {
    file: RelativePath,
    dir: String,
    name: String,
    runner: &'r RunnerPlants,
    routed: Option<usize>,
    place: Option<(usize, Place)>,
}

/// Every repository test file of `files` (ADR-072, D13), in their order:
/// a file the configuration's suffixes route to a suite, which takes that
/// suite's runner, and a file one of the plans' runners finds by its
/// default names, which takes the first such runner in plan order; never
/// a file under a `node_modules` directory, and never one the runner it
/// would take does not list (jest's haste map, ADR-096 D6). With the
/// number of files the default names find alone, which no configuration
/// changes.
fn test_files<'r>(
    files: &[RelativePath],
    suites: &[SuiteInfo],
    per_suite: &[&'r RunnerPlants],
    by_plan: &[&'r RunnerPlants],
) -> (Vec<TestFile<'r>>, usize) {
    let mut out = Vec::new();
    let mut named = 0;
    for file in files {
        let path = file.as_str();
        if path.split('/').any(|c| c == "node_modules") {
            continue;
        }
        let (dir, name) = match path.rfind('/') {
            Some(at) => (&path[..at], &path[at + 1..]),
            None => ("", path),
        };
        let by_name = by_plan.iter().find(|r| r.finds(path));
        named += usize::from(by_name.is_some());
        // A file the routed suite's runner never lists is no test file of
        // that suite (ADR-096, D6).
        let routed =
            route(name, suites).filter(|(k, _)| per_suite.get(*k).is_some_and(|r| r.lists(path)));
        let runner = match (routed, by_name) {
            (Some((k, _)), _) => per_suite.get(k).copied(),
            (None, Some(runner)) => Some(*runner),
            (None, None) => None,
        };
        let Some(runner) = runner else {
            continue;
        };
        // The place P1 and P2 take: their file must not be a file of the
        // commit, the configuration must route it to this suite, and the
        // suite's runner must list it.
        let place = routed.and_then(|(k, suffix)| {
            let place = Place {
                dir: String::from(dir),
                suffix: suffix.clone(),
            };
            let plant = place.name();
            let at = joined(dir, &plant);
            let tracked = files
                .binary_search_by(|f| f.as_str().as_bytes().cmp(at.as_bytes()))
                .is_ok();
            (!tracked
                && route(&plant, suites).map(|(other, _)| other) == Some(k)
                && per_suite.get(k).is_some_and(|r| r.lists(&at)))
            .then_some((k, place))
        });
        out.push(TestFile {
            file: file.clone(),
            dir: String::from(dir),
            name: String::from(name),
            runner,
            routed: routed.map(|(k, _)| k),
            place,
        });
    }
    (out, named)
}

/// What a measured step produced, before its usage is known.
enum Produced {
    Proposal(Proposal, Transcript),
    Trial {
        exemptions: Vec<ExemptionRecord>,
        egress: Option<EgressSummary>,
        result: TrialResult,
    },
    Confirmation {
        run: u32,
        result: TrialResult,
    },
    Probed {
        declared: Vec<DeclaredCheck>,
        places: Vec<String>,
        skipped_l: Vec<String>,
        skipped_t: Vec<String>,
        observations: Vec<ProbeObservation>,
    },
    /// The observations and the suites P3 was opened for (ADR-105).
    Plants(Vec<PlantObservation>, Vec<String>),
    Adopted(EvidenceRef),
}

impl Produced {
    fn into_event(self, usage: Usage) -> BuildEvent {
        match self {
            Produced::Proposal(proposal, transcript) => BuildEvent::ProposalWritten {
                proposal,
                transcript,
                usage,
            },
            Produced::Trial {
                exemptions,
                egress,
                result,
            } => BuildEvent::TrialFinished {
                exemptions,
                egress,
                result,
                usage,
            },
            Produced::Confirmation { run, result } => {
                BuildEvent::ConfirmationFinished { run, result, usage }
            }
            Produced::Probed {
                declared,
                places,
                skipped_l,
                skipped_t,
                observations,
            } => BuildEvent::ChecksProbed {
                declared,
                places,
                skipped_l,
                skipped_t,
                observations,
                usage,
            },
            Produced::Plants(observations, guarded) => BuildEvent::PlantsFinished {
                observations,
                guarded,
                usage,
            },
            Produced::Adopted(config) => BuildEvent::Adopted { config, usage },
        }
    }
}

/// The build's own state beside the domain's: the request's input, the
/// base the pods open from, the prepared layer of the attempt under trial
/// and the clock's last reading.
struct Session {
    repo: RepoUrl,
    commit: CommitSha,
    /// The origin every configuration of this build gets: `Agent` for a
    /// proposal, `Operator` for the operator's own.
    origin: ImageOrigin,
    runners: Vec<RunnerPlants>,
    build: String,
    /// The fetched commit and its snapshot, fetched once.
    base: Option<(CheckoutId, Vec<u8>)>,
    /// The commit's test files' bytes, each read once (D13).
    test_bytes: BTreeMap<String, Vec<u8>>,
    /// The layer of the attempt under trial, until its last pod ran.
    layer: Option<(u32, PreparedId)>,
    /// The configuration `Adopt` wrote.
    adopted: Option<ReplicaConfig>,
    /// Every layer a step could not release, for `BuildReport::cleanup`.
    cleanup: Vec<String>,
    /// The latest clock reading (ADR-004, D5).
    last: Option<u64>,
    /// The places of each suite whose plant file ran in the trial of
    /// this attempt, by suite name (ADR-072, D13): where the
    /// confirmations and pods P1 and P2 plant theirs.
    covered: Option<(u32, Covered)>,
    /// The code checks the probe of this attempt read, as the layer's
    /// configuration states them (ADR-080, D6): what the report shows.
    probed: Option<(u32, Vec<CheckCommand>)>,
    /// The pairs of suites the trial of this attempt saw overlap
    /// ([`overlap_of`], #303): suites that plant in separate pods.
    overlap: Option<(u32, BTreeSet<(usize, usize)>)>,
}

fn refused(step: TrialStep, detail: String) -> TrialResult {
    TrialResult::Refused {
        step,
        detail: cap_detail(detail),
    }
}

/// A refused result with what a later failure added to its detail.
fn amended(result: TrialResult, what: &str, error: &dyn fmt::Display) -> TrialResult {
    match result {
        TrialResult::Refused { step, detail } => {
            refused(step, format!("{detail}; {what} failed: {error}"))
        }
        TrialResult::Green { .. } => refused(
            TrialStep::Baseline,
            format!("{what} failed: {error}; the green run is discarded"),
        ),
    }
}

/// The selections of pod P1 (ADR-072, D7), in the order they run.
const P1_RUNS: [PlantSelection; 6] = [
    PlantSelection::Suite,
    PlantSelection::Single(PlantCase::Pass),
    PlantSelection::Single(PlantCase::Fail),
    PlantSelection::Single(PlantCase::Flaky),
    PlantSelection::Single(PlantCase::Snapshot),
    PlantSelection::File,
];

/// The selections of pod P2.
const P2_RUNS: [PlantSelection; 3] = [
    PlantSelection::Suite,
    PlantSelection::Single(PlantCase::Unhandled),
    PlantSelection::File,
];

/// The planted cases a report gives, by the name a report of the form
/// `names` gives a planted case below its suites ([`PlantCase::suites`]:
/// none but for P3's crash and late cases, ADR-105; ADR-096, D6), in
/// report order. A single-test run (`chosen`) the port refused because
/// its report held only the runner's own failure of the file is
/// [`PlantRun::FileFailedAlone`] ([`file_failed_alone`], ADR-096 D8).
///
/// `guard` maps P3's armed files to their planted cases (ADR-105, D8):
/// the code the guard's sentence gives in a failed or errored case of one
/// of them ([`guard_codes`]) is recorded for its case in `exits`, and a
/// run without a report whose output holds one of the guard's lines
/// ([`guard_line`]) is [`PlantRun::GuardStopped`]. Empty for P1 and P2.
fn plant_run(
    result: Result<TestReport, ReplicaError>,
    names: ReportNames,
    chosen: &Selection,
    guard: &[(&RelativePath, PlantCase)],
) -> PlantRun {
    let report = match result {
        Ok(report) => report,
        Err(ReplicaError::NoReport { output, .. }) => {
            return match guard_line(&output) {
                Some(line) if !guard.is_empty() => PlantRun::GuardStopped { line },
                _ => PlantRun::NoReport,
            };
        }
        Err(ReplicaError::Selection { detail, failures }) if file_failed_alone(chosen, &detail) => {
            let mut exits = Vec::new();
            if let Selection::Single { file, .. } = chosen
                && let Some((_, case)) = guard.iter().find(|(path, _)| *path == file)
            {
                for code in guard_codes(&failures) {
                    push_exit(&mut exits, *case, code);
                }
            }
            return PlantRun::FileFailedAlone {
                detail: plant_detail(
                    ReplicaError::Selection {
                        detail,
                        failures: Vec::new(),
                    }
                    .to_string(),
                ),
                exits,
            };
        }
        Err(error) => {
            return PlantRun::Refused {
                detail: plant_detail(error.to_string()),
            };
        }
    };
    let mut cases = Vec::new();
    let mut unplanted_failures = 0u64;
    let mut exits = Vec::new();
    for run in &report.runs {
        for case in &run.cases {
            if matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
                && let Some((_, planted)) =
                    guard.iter().find(|(path, _)| path.as_str() == case.file)
            {
                for code in guard_codes(&case.failures) {
                    push_exit(&mut exits, *planted, code);
                }
            }
            let Some(planted) = PlantCase::ALL
                .into_iter()
                .find(|c| names.of(c.suites(), c.name()) == case.name)
            else {
                // A failure that is no plant's: P3 needs to know a red run
                // had one (ADR-105).
                if matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored) {
                    unplanted_failures = unplanted_failures.saturating_add(1);
                }
                continue;
            };
            let outcome = match case.outcome {
                CaseOutcome::Passed => PlantedOutcome::Passed,
                CaseOutcome::Failed => PlantedOutcome::Failed,
                CaseOutcome::Errored => PlantedOutcome::Errored,
                CaseOutcome::Skipped => PlantedOutcome::Skipped,
            };
            cases.push((planted, outcome));
        }
    }
    PlantRun::Ran {
        green: report.green,
        suites: report.runs.iter().map(|r| r.suite.clone()).collect(),
        cases,
        unplanted_failures,
        exits,
    }
}

/// Adds the guard's code for `case` to `exits` unless it is there
/// already: jest-junit writes the failure of a dead file twice, with one
/// sentence each (ADR-105, D8).
fn push_exit(exits: &mut Vec<(PlantCase, u8)>, case: PlantCase, code: u8) {
    if !exits.contains(&(case, code)) {
        exits.push((case, code));
    }
}

/// The codes the guard's sentence gives in `failures`' messages and texts,
/// in report order (ADR-105, D8): each place where the whole sentence
/// stands byte for byte, [`GUARD_SENTENCE_HEAD`], a code of 1 to 3 ASCII
/// digits without a leading zero up to 255, then [`GUARD_SENTENCE_TAIL`].
/// A sentence cut short, with a longer or larger code or with other
/// letters gives none.
fn guard_codes(failures: &[CaseFailure]) -> Vec<u8> {
    let mut codes = Vec::new();
    for failure in failures {
        for text in failure.message.iter().chain([&failure.text]) {
            let mut rest = text.as_str();
            while let Some(at) = rest.find(GUARD_SENTENCE_HEAD) {
                rest = &rest[at + GUARD_SENTENCE_HEAD.len()..];
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                let code = &rest[..digits];
                if (1..=3).contains(&digits)
                    && (digits == 1 || !code.starts_with('0'))
                    && rest[digits..].starts_with(GUARD_SENTENCE_TAIL)
                    && let Ok(code) = code.parse::<u8>()
                {
                    codes.push(code);
                }
            }
        }
    }
    codes
}

/// The guard's line a run's output holds (ADR-105, D8): a whole line that
/// is [`GUARD_LINE_HEAD`], a count of 1 or more in ASCII digits without a
/// leading zero, then [`GUARD_HELD_NO_FILE`] or [`GUARD_FORCED_EXIT`].
/// An output that holds both lines, or neither, gives none.
fn guard_line(output: &str) -> Option<GuardLine> {
    let mut found = None;
    for text in output.split('\n') {
        let Some(rest) = text.strip_prefix(GUARD_LINE_HEAD) else {
            continue;
        };
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || rest.starts_with('0') {
            continue;
        }
        let line = match &rest[digits..] {
            words if words == GUARD_HELD_NO_FILE => GuardLine::HeldNoFile,
            words if words == GUARD_FORCED_EXIT => GuardLine::ForcedExit,
            _ => continue,
        };
        match found {
            Some(seen) if seen != line => return None,
            _ => found = Some(line),
        }
    }
    found
}

/// Whether `detail` is, byte for byte, the refusal the `Replica` port's
/// single-test verdict gives the selection `chosen` when the report holds
/// no case of it, only skipped cases and the runner's own failed or
/// errored case named after the file (ADR-072, D15; `boneli-replica-toml`'s
/// `verdict::single`, which `file_failed_alone_is_the_verdicts_text` there
/// pins against [`single_refusal_of_file_failure`]). Only a whole match
/// counts: every other `Selection` refusal, one that names a case the
/// report holds included, stays a refused run. A text that drifts from the
/// verdict's only refuses more, never passes a run (ADR-096, D8).
fn file_failed_alone(chosen: &Selection, detail: &str) -> bool {
    match chosen {
        Selection::Single { file, name } => {
            detail == single_refusal_of_file_failure(file.as_str(), name)
        }
        Selection::Baseline | Selection::File { .. } | Selection::Suite { .. } => false,
    }
}

/// The detail of the `Selection` refusal the single-test verdict gives a
/// report of the case `name` in `file` that holds no case of it, only
/// skipped cases and the runner's own failure of the file (ADR-072, D15;
/// ADR-096, D8): the name escaped as the verdict escapes text for a detail
/// (its first 64 characters, each `char::escape_debug`, then `...` when
/// more follow), both quoted as `{:?}` quotes them.
pub fn single_refusal_of_file_failure(file: &str, name: &str) -> String {
    let mut escaped: String = name.chars().take(64).flat_map(char::escape_debug).collect();
    if name.chars().nth(64).is_some() {
        escaped.push_str("...");
    }
    format!(
        "the report of {escaped:?} in {file:?} holds no case of it, only skipped ones and the \
         runner's own failure of the file"
    )
}

/// Why a baseline report is not green, for the agent: each suite's exit
/// status and counts of the repository's cases, and its first failed or
/// errored ones; the planted cases and the run's counted ones (`own`,
/// D13) are left out.
fn not_green(report: &TestReport, own: &BTreeSet<&str>) -> String {
    let is_planted = |name: &str| is_planted(name, own);
    let mut out = String::from("the baseline is not green:");
    for run in &report.runs {
        let count = |o| {
            run.cases
                .iter()
                .filter(|c| c.outcome == o && !is_planted(&c.name))
                .count()
        };
        let _ = write!(
            out,
            " suite {:?} exited {:?} with {} passed, {} failed, {} errored, {} skipped",
            run.suite,
            run.status,
            count(CaseOutcome::Passed),
            count(CaseOutcome::Failed),
            count(CaseOutcome::Errored),
            count(CaseOutcome::Skipped),
        );
        let failing: Vec<(&str, &str)> = run
            .cases
            .iter()
            .filter(|c| {
                !is_planted(&c.name)
                    && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
            })
            .take(10)
            .map(|c| (c.file.as_str(), c.name.as_str()))
            .collect();
        if !failing.is_empty() {
            let _ = write!(out, " (failing: {failing:?})");
        }
        out.push(';');
    }
    out
}

/// Lower-case hexadecimal of `bytes`: a token's unique part from any id
/// the `Ids` port gives, in the letters [`plant_token`] admits.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `name` in `dir`, `""` being the workspace itself.
fn joined(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        String::from(name)
    } else {
        format!("{dir}/{name}")
    }
}

/// `paths` for a counted run's detail (D13): each sorted and quoted,
/// except a token of `counted` (of any suite) or a mark beside one, which only the
/// closing count names, so a detail never carries a token's name.
fn shown_paths<'p>(paths: impl Iterator<Item = &'p str>, counted: &[Counted]) -> String {
    let own = |path: &str| {
        counted.iter().any(|c| {
            c.tokens.iter().any(|token| {
                !token.is_empty()
                    && path
                        .strip_prefix(joined(&c.dir, token).as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
            })
        })
    };
    let (hidden, mut shown): (Vec<&str>, Vec<&str>) = paths.partition(|p| own(p));
    shown.sort_unstable();
    let mut out = format!("{shown:?}");
    if !hidden.is_empty() {
        let _ = write!(out, " and {} of the runner's own files", hidden.len());
    }
    out
}

/// The request's rules (ADR-072, D9), checked before anything runs.
fn request_problem(request: &BuildRequest) -> Option<String> {
    if matches!(request.source, Source::Agent) && request.runners.is_empty() {
        return Some(String::from(
            "an agent's build needs at least one runner to plant for",
        ));
    }
    if let Source::Operator(config) = &request.source
        && config.origin != ImageOrigin::Operator
    {
        return Some(String::from(
            "the operator's configuration must have the operator's origin",
        ));
    }
    let placeholder = RelativePath::parse("boneli-plant").ok()?;
    for (k, runner) in request.runners.iter().enumerate() {
        if is_blank(&runner.name) {
            return Some(format!("runner {k} has a blank name"));
        }
        if runner.name.len() > MAX_BUILD_NAME_BYTES {
            return Some(format!(
                "runner {k} has a name over {MAX_BUILD_NAME_BYTES} bytes, which no plan can \
                 name within a suite name's bound (ADR-072, D10)"
            ));
        }
        if request.runners[..k].iter().any(|r| r.name == runner.name) {
            return Some(format!("the runner {:?} is named twice", runner.name));
        }
        let files = [
            (
                "P1",
                &runner.pass_fail,
                &[PLANT_PASS, PLANT_FAIL, PLANT_FLAKY, PLANT_SNAPSHOT][..],
            ),
            ("counted", &runner.counted, &COUNTED_CASES[..]),
            ("P2", &runner.unhandled, &[PLANT_UNHANDLED][..]),
        ];
        for (pod, text, names) in files {
            if let Some(name) = names.iter().find(|name| !text.contains(*name)) {
                return Some(format!(
                    "the {pod} template of the runner {:?} does not hold the case {name:?}",
                    runner.name
                ));
            }
            // A counted run is judged by its count of failures: the block
            // holds the counted cases' failures and nothing more (D13).
            if pod == "counted"
                && let Some(name) = [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED]
                    .iter()
                    .find(|name| text.contains(*name))
            {
                return Some(format!(
                    "the counted template of the runner {:?} holds the case {name:?}",
                    runner.name
                ));
            }
            // The suites' names and the depths are placeholders too
            // (D13).
            if pod == "counted"
                && let Some(name) = COUNTED_SUITES
                    .iter()
                    .chain(&[COUNTED_DEPTHS])
                    .find(|name| !text.contains(*name))
            {
                return Some(format!(
                    "the counted template of the runner {:?} does not hold the placeholder \
                     {name:?}",
                    runner.name
                ));
            }
            let file = [(placeholder.clone(), text.as_bytes().to_vec())];
            if let Some(problem) = plant_problem(&file) {
                return Some(format!(
                    "the {pod} template of the runner {:?} cannot be planted: {problem}",
                    runner.name
                ));
            }
        }
        // P3's files hold the guard cases, the crash and late ones in the
        // guard suite, each plantable (ADR-105).
        if let Some(guard) = &runner.guard {
            let holds = [
                (0, &[PLANT_TODO, PLANT_WORKER, PLANT_CRAWLER][..]),
                (1, &[PLANT_CRASH, PLANT_GUARD_SUITE][..]),
                (2, &[PLANT_IDLE][..]),
                (3, &[PLANT_LATE, PLANT_GUARD_SUITE][..]),
            ];
            for (k, names) in holds {
                if let Some(name) = names.iter().find(|name| !guard.files[k].contains(*name)) {
                    return Some(format!(
                        "the guard file {:?} of the runner {:?} does not hold the name {name:?}",
                        GUARD_FILES[k], runner.name
                    ));
                }
            }
            for (stem, text) in GUARD_FILES.iter().zip(&guard.files) {
                let file = [(placeholder.clone(), text.as_bytes().to_vec())];
                if let Some(problem) = plant_problem(&file) {
                    return Some(format!(
                        "the guard file {stem:?} of the runner {:?} cannot be planted: {problem}",
                        runner.name
                    ));
                }
            }
        }
        // `*` alone would put the cases into every file (D13).
        for name in &runner.tests {
            if let Some(problem) = test_name_problem(name) {
                return Some(format!(
                    "the runner {:?} has the test name {name:?}: {problem}",
                    runner.name
                ));
            }
        }
    }
    None
}

impl BuildEnvironment<'_> {
    /// Runs one build to its outcome.
    ///
    /// Start order, as `DebugTicket`'s (ADR-004, D5): the request's rules,
    /// the operator's configuration into `Evidence`, an id from `Ids`,
    /// `Build::new`, `Requested` through `Build::handle`, and only then the
    /// log and its first event. A refusal before the log is created stores
    /// nothing. Every command then runs as one measured step, and its event
    /// is appended only after the build accepted it. Whatever ends the
    /// loop, a layer still prepared is released; what fails there is in
    /// the report's `cleanup`.
    pub fn run(&self, request: BuildRequest) -> Result<BuildReport, BuildEnvironmentError> {
        if let Some(detail) = request_problem(&request) {
            return Err(BuildEnvironmentError::Request { detail });
        }
        let BuildRequest {
            repo,
            commit,
            source,
            budget,
            runners,
        } = request;
        let (origin, operator, build_source) = match source {
            Source::Agent => (ImageOrigin::Agent, None, BuildSource::Agent),
            Source::Operator(config) => {
                let stored = self
                    .put(&config.bytes)
                    .map_err(BuildEnvironmentError::Evidence)?;
                (
                    ImageOrigin::Operator,
                    Some(config),
                    BuildSource::Operator { config: stored },
                )
            }
        };
        let id = BuildId::new(String::from(self.ids.run_id().as_str()))
            .map_err(BuildEnvironmentError::Domain)?;
        let build = Build::new(id.clone(), budget).map_err(BuildEnvironmentError::Domain)?;
        let requested = BuildEvent::Requested {
            commit: commit.clone(),
            source: build_source,
        };
        let (build, first) = build
            .handle(requested.clone())
            .map_err(BuildEnvironmentError::Domain)?;
        self.builds
            .create(&id, &BuildStart { limits: budget })
            .map_err(store_error(BuildEventKind::Requested))?;
        self.builds
            .append(&id, &requested)
            .map_err(store_error(BuildEventKind::Requested))?;
        let mut session = Session {
            repo,
            commit,
            origin,
            runners,
            build: String::from(id.as_str()),
            base: None,
            test_bytes: BTreeMap::new(),
            layer: None,
            adopted: None,
            cleanup: Vec::new(),
            last: None,
            covered: None,
            probed: None,
            overlap: None,
        };
        let mut commands = first.clone();
        let driven = self.drive(&id, build, first, &mut session, &mut commands);
        let mut cleanup = core::mem::take(&mut session.cleanup);
        if let Some((_, layer)) = session.layer.take()
            && let Err(error) = self.replica.release(&layer)
        {
            cleanup.push(format!(
                "releasing the prepared layer {:?} failed: {error}",
                layer.as_str()
            ));
        }
        // A build that returns no report still names what it left.
        let build = match driven.and_then(finished) {
            Ok(build) => build,
            Err(error) if cleanup.is_empty() => return Err(error),
            Err(error) => {
                return Err(BuildEnvironmentError::Leaked {
                    error: Box::new(error),
                    cleanup,
                });
            }
        };
        let config = match build.stage() {
            BuildStage::Done(BuildOutcome::Ready { agent: true, .. }) => session.adopted,
            BuildStage::Done(BuildOutcome::Ready { agent: false, .. }) => operator,
            _ => None,
        };
        let checks = match (build.stage(), session.probed) {
            (
                BuildStage::Done(BuildOutcome::Ready {
                    agent: true,
                    checks,
                    ..
                }),
                Some((_, declared)),
            ) => agent_checks(declared, checks),
            _ => Vec::new(),
        };
        Ok(BuildReport {
            build,
            commands,
            config,
            checks,
            cleanup,
        })
    }

    /// The command loop: each command as one step, its event through the
    /// build and into the log.
    fn drive(
        &self,
        id: &BuildId,
        mut build: Build,
        first: Vec<BuildCommand>,
        session: &mut Session,
        commands: &mut Vec<BuildCommand>,
    ) -> Result<Build, BuildEnvironmentError> {
        let mut queue = VecDeque::from(first);
        while let Some(command) = queue.pop_front() {
            let event = self.execute(session, command);
            let (next, more) = build
                .handle(event.clone())
                .map_err(BuildEnvironmentError::Domain)?;
            self.builds
                .append(id, &event)
                .map_err(store_error(event.kind()))?;
            build = next;
            commands.extend(more.iter().cloned());
            queue.extend(more);
        }
        Ok(build)
    }

    /// Executes one command as one measured step.
    fn execute(&self, session: &mut Session, command: BuildCommand) -> BuildEvent {
        match command {
            BuildCommand::Propose {
                commit,
                attempt,
                feedback,
            } => self.measured(session, |this, session| {
                this.propose(session, commit, attempt, feedback)
            }),
            BuildCommand::Try {
                attempt,
                config,
                plans,
            } => self.measured(session, |this, session| {
                (0, this.trial(session, attempt, &config, &plans))
            }),
            BuildCommand::Confirm {
                attempt,
                config,
                run,
                plans,
            } => self.measured(session, |this, session| {
                (0, this.confirmation(session, attempt, &config, run, &plans))
            }),
            BuildCommand::ProbeChecks { attempt, config } => self
                .measured(session, |this, session| {
                    (0, this.probe(session, attempt, &config))
                }),
            BuildCommand::Plant {
                attempt,
                config,
                plans,
                crash_codes,
            } => self.measured(session, |this, session| {
                (
                    0,
                    this.plants(session, attempt, &config, &plans, crash_codes),
                )
            }),
            BuildCommand::Adopt {
                config,
                minimums,
                egress,
                checks,
            } => self.measured(session, |this, session| {
                (0, this.adoption(session, &config, minimums, egress, checks))
            }),
        }
    }

    /// Runs a step between two `Clock` readings, as `DebugTicket` does
    /// (ADR-004, D5): its cost and the difference of the readings are its
    /// usage. A first reading below the build's previous one ends the
    /// build as `JobFailed` before the step runs; a second one below the
    /// first ends it with duration 0 and the step's cost, its detail
    /// keeping a trial's exempted pulls or the step's own failure first.
    fn measured(
        &self,
        session: &mut Session,
        step: impl FnOnce(&Self, &mut Session) -> (u64, Result<Produced, String>),
    ) -> BuildEvent {
        let before = self.clock.now_ms();
        if let Some(previous) = session.last.filter(|previous| before < *previous) {
            return BuildEvent::JobFailed {
                detail: format!("the clock went backwards: {previous} ms, then {before} ms"),
                usage: Usage::default(),
            };
        }
        let (cost_micro_usd, result) = step(self, session);
        let after = self.clock.now_ms();
        session.last = Some(after);
        let Some(duration_ms) = after.checked_sub(before) else {
            let clock = format!("the clock went backwards: {before} ms, then {after} ms");
            // The step's result is dropped, but not what a prepare ran
            // under an exemption (ADR-032 S5, D1): a trial's pulls lead
            // the detail, and a failed step's detail, which leads with
            // them already, comes first.
            let detail = match &result {
                Ok(Produced::Trial { exemptions, .. }) => match exempted_pulls(exemptions) {
                    Some(pulls) => format!("{pulls}; {clock}"),
                    None => clock,
                },
                Ok(_) => clock,
                Err(failed) => format!("{failed}; then {clock}"),
            };
            return BuildEvent::JobFailed {
                detail: cap_detail(detail),
                usage: Usage {
                    cost_micro_usd,
                    duration_ms: 0,
                },
            };
        };
        let usage = Usage {
            cost_micro_usd,
            duration_ms,
        };
        match result {
            Ok(produced) => produced.into_event(usage),
            Err(detail) => BuildEvent::JobFailed {
                detail: cap_detail(detail),
                usage,
            },
        }
    }

    /// `Propose`: the agent's job. A configuration is stored as evidence
    /// and enters the build as `Agent` (ADR-032 S5's binding, R3 of #14):
    /// this is the only place agent bytes become a configuration.
    fn propose(
        &self,
        session: &Session,
        commit: CommitSha,
        attempt: u32,
        feedback: Vec<AttemptFeedback>,
    ) -> (u64, Result<Produced, String>) {
        let last_config = match feedback.last() {
            Some(last) => match self.load("the last configuration", &last.config) {
                Ok(bytes) => Some(bytes),
                Err(detail) => return (0, Err(detail)),
            },
            None => None,
        };
        let request = EnvironmentRequest {
            commit,
            attempt,
            policy: self.replica.agent_policy(),
            runners: session.runners.iter().map(|r| r.name.clone()).collect(),
            previous: feedback.into_iter().map(for_the_agent).collect(),
            last_config,
        };
        let report = match self.agent.propose_environment(&request) {
            Ok(report) => report,
            Err(failure) => {
                return (
                    failure.cost_micro_usd(),
                    Err(String::from(failure.detail())),
                );
            }
        };
        let cost = report.cost_micro_usd;
        let transcript = report.transcript;
        if let Transcript::Stored(reference) = &transcript {
            let n = reference.as_str().len();
            if n > MAX_EVIDENCE_REF_BYTES {
                return (
                    cost,
                    Err(format!(
                        "the agent's transcript reference is {n} bytes, over the \
                         {MAX_EVIDENCE_REF_BYTES} a build log keeps (ADR-072, D10)"
                    )),
                );
            }
        }
        let produced = match report.proposal {
            EnvironmentProposal::Config { bytes, suites } => self
                .put(&bytes)
                .map_err(|e| format!("storing the proposal failed: {e}"))
                .map(|config| {
                    // Over-long plans stay over their bounds as logged,
                    // and `counted_plan` refuses them at `Check` (D10).
                    Produced::Proposal(
                        Proposal::Config {
                            config,
                            suites: logged_plans(suites),
                        },
                        transcript,
                    )
                }),
            EnvironmentProposal::Question { text } if is_blank(&text) => {
                Err(String::from("the agent asked a blank question"))
            }
            EnvironmentProposal::Question { text } => Ok(Produced::Proposal(
                Proposal::Question {
                    text: cap_detail(text),
                },
                transcript,
            )),
        };
        (cost, produced)
    }

    /// The configuration of a command, with the build's origin.
    fn config(&self, session: &Session, reference: &EvidenceRef) -> Result<ReplicaConfig, String> {
        Ok(ReplicaConfig {
            bytes: self.load("the configuration", reference)?,
            origin: session.origin,
        })
    }

    /// The commit's checkout and snapshot, fetched on first use.
    fn base(&self, session: &mut Session) -> Result<(CheckoutId, Vec<u8>), String> {
        if let Some(base) = &session.base {
            return Ok(base.clone());
        }
        let checkout = self
            .git
            .fetch_base(&session.repo, &session.commit)
            .map_err(|e| format!("fetching the commit failed: {e}"))?;
        let snapshot = self
            .git
            .snapshot(&checkout)
            .map_err(|e| format!("the commit's snapshot failed: {e}"))?;
        session.base = Some((checkout.clone(), snapshot.clone()));
        Ok((checkout, snapshot))
    }

    /// `Try`, in order: check, the egress session, prepare, its close,
    /// then run 1 in a fresh pod ([`Self::pod_run`]). A refusal releases
    /// the layer; a green trial keeps it for the confirmations.
    fn trial(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
        plans: &[SuitePlan],
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let early = |result| Produced::Trial {
            exemptions: Vec::new(),
            egress: None,
            result,
        };
        if let Err(error) = self.replica.check(&config) {
            return Ok(early(refused(TrialStep::Check, error.to_string())));
        }
        let hosts = match self.replica.egress(&config) {
            Ok(hosts) => hosts,
            Err(error) => return Ok(early(refused(TrialStep::Check, error.to_string()))),
        };
        if let Some(detail) = hosts_problem(&hosts) {
            return Ok(early(refused(TrialStep::Check, detail)));
        }
        // An agent's prepare sees the commit with the counted cases at the
        // end of every test file and no token (D13): a copy it keeps for
        // a later step sends lines of no token of the run.
        let workspace = if session.origin == ImageOrigin::Agent {
            let (base, _) = self.base(session)?;
            let (_, _, files) = match self.counted_plan(session, 0, &config, plans, &base)? {
                Ok(planned) => planned,
                Err((step, detail)) => return Ok(early(refused(step, detail))),
            };
            self.extended(&base, &files)?.1
        } else {
            self.base(session)?.1
        };
        let opened = if hosts.is_empty() {
            None
        } else {
            Some(
                self.egress
                    .open(&hosts)
                    .map_err(|e| format!("opening the egress session failed: {e}"))?,
            )
        };
        let report = self.replica.prepare(
            &config,
            &WorkspaceBytes::new(workspace),
            opened.as_ref().map(|s| s.broker.clone()),
        );
        let exemptions: Vec<ExemptionRecord> = report
            .exemptions
            .iter()
            .map(|e| ExemptionRecord {
                container: String::from(e.container.as_str()),
                image: e.image.clone(),
                digest: e.digest.clone(),
                registry: e.exemption.registry.clone(),
                scope: e.exemption.scope.clone(),
            })
            .collect();
        let (exemptions, over) = logged_exemptions(exemptions);
        // An exempted pull ran in the Prepare pod however the trial ends
        // (ADR-032 S5, D1): a job that fails from here on logs it first in
        // its detail, ahead of anything `cap_detail` could cut.
        let pulls = exempted_pulls(&exemptions);
        let failed = |detail: String| match &pulls {
            Some(pulls) => format!("{pulls}; {detail}"),
            None => detail,
        };
        let egress = match opened.map(|s| self.close_egress(&s, &hosts)).transpose() {
            Ok(egress) => egress,
            Err(detail) => {
                // The layer the prepare made has no later step to release
                // it: a failure here is named in the detail and kept for
                // `cleanup` (review run 1 of #268).
                if let Ok(prepared) = &report.result
                    && let Err(error) = self.replica.release(prepared)
                {
                    let note = format!(
                        "releasing the prepared layer {:?} failed: {error}",
                        prepared.as_str()
                    );
                    session.cleanup.push(note.clone());
                    return Err(failed(format!("{detail}; {note}")));
                }
                return Err(failed(detail));
            }
        };
        let prepared = match report.result {
            Ok(prepared) => prepared,
            Err(error) => {
                let detail = match over {
                    Some(over) => format!("{error}; {over}"),
                    None => error.to_string(),
                };
                return Ok(Produced::Trial {
                    exemptions,
                    egress,
                    result: refused(TrialStep::Prepare, detail),
                });
            }
        };
        session.layer = Some((attempt, prepared));
        if let Some(over) = over {
            let result = self.release_after(session, refused(TrialStep::Prepare, over));
            return Ok(Produced::Trial {
                exemptions,
                egress,
                result,
            });
        }
        let counted = (session.origin == ImageOrigin::Agent).then_some((&config, plans));
        let mut result = self.pod_run(session, attempt, 1, counted).map_err(failed)?;
        if matches!(result, TrialResult::Refused { .. }) {
            result = self.release_after(session, result);
        }
        Ok(Produced::Trial {
            exemptions,
            egress,
            result,
        })
    }

    /// Closes the prepare's egress session and stores its log.
    ///
    /// The record's connections name each host once, and only hosts the
    /// session allowed (the `Egress` contract), so they are as many as
    /// `hosts` at most; one that does not breaks the contract and fails
    /// the job. The refused hosts are kept as [`logged_refused`] keeps
    /// them (D10).
    fn close_egress(
        &self,
        session: &EgressSession,
        hosts: &[String],
    ) -> Result<EgressSummary, String> {
        let record = self
            .egress
            .close(session)
            .map_err(|e| format!("closing the egress session failed: {e}"))?;
        for (k, (host, _)) in record.connections.iter().enumerate() {
            let shown = cap_text(host.clone(), MAX_HOST_BYTES);
            if !hosts.contains(host) {
                return Err(format!(
                    "the egress record names {shown:?}, which the session did not allow"
                ));
            }
            if record.connections[..k].iter().any(|(h, _)| h == host) {
                return Err(format!("the egress record names {shown:?} twice"));
            }
        }
        let log = self
            .put(&record.log)
            .map_err(|e| format!("storing the egress log failed: {e}"))?;
        let (refused, refused_left_out) = logged_refused(record.refused);
        Ok(EgressSummary {
            log,
            connections: record.connections,
            refused,
            refused_left_out,
        })
    }

    /// `Confirm`: run `run` in a fresh pod from the trial's layer. The
    /// layer is released after a refusal and after the operator's last
    /// run, which no plant step follows.
    fn confirmation(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
        run: u32,
        plans: &[SuitePlan],
    ) -> Result<Produced, String> {
        // Only an agent's configuration is judged on counted runs (D13).
        let config = match session.origin {
            ImageOrigin::Agent => Some(self.config(session, reference)?),
            _ => None,
        };
        let counted = config.as_ref().map(|c| (c, plans));
        let mut result = self.pod_run(session, attempt, run, counted)?;
        let last = session.origin == ImageOrigin::Operator && run >= GREEN_RUNS;
        if last || matches!(result, TrialResult::Refused { .. }) {
            result = self.release_after(session, result);
        }
        Ok(Produced::Confirmation { run, result })
    }

    /// Releases the attempt's layer after its last run; a failure voids
    /// the run's result.
    fn release_after(&self, session: &mut Session, result: TrialResult) -> TrialResult {
        match session.layer.take() {
            Some((_, layer)) => match self.replica.release(&layer) {
                Ok(()) => result,
                Err(error) => {
                    session.cleanup.push(format!(
                        "releasing the prepared layer {:?} failed: {error}",
                        layer.as_str()
                    ));
                    amended(result, "releasing the prepared layer", &error)
                }
            },
            None => result,
        }
    }

    /// The layer of `attempt`.
    fn layer(session: &Session, attempt: u32) -> Result<PreparedId, String> {
        match &session.layer {
            Some((a, layer)) if *a == attempt => Ok(layer.clone()),
            _ => Err(format!("attempt {attempt} has no prepared layer")),
        }
    }

    /// One green-run candidate: a pod opened from the layer with the
    /// commit's snapshot, integrity A, the baseline on the run
    /// `<build>-a<attempt>-r<run>`, integrity B, and the close. A close that
    /// fails voids the result (ADR-072, D9). The operator's configuration
    /// runs in a `Verify` pod as it is. An agent's (`counted`) runs in an
    /// `Agent` pod with a tally session, on the commit with the run's
    /// counted cases at the end of every repository test file and their
    /// tokens beside them ([`Self::counted_plan`], [`Git::with_files`]), so
    /// they are in the workspace before setup, the data steps or the
    /// command run (D13), and is judged by [`judge_counted`] once the pod
    /// and the tally are closed.
    fn pod_run(
        &self,
        session: &mut Session,
        attempt: u32,
        run: u32,
        counted: Option<(&ReplicaConfig, &[SuitePlan])>,
    ) -> Result<TrialResult, String> {
        let layer = Self::layer(session, attempt)?;
        let (base, workspace) = self.base(session)?;
        let run_id = RunId::new(format!("{}-a{attempt}-r{run}", session.build));
        let Some((config, plans)) = counted else {
            let pod = match self.replica.open(
                &layer,
                Phase::Verify,
                &WorkspaceBytes::new(workspace),
                Vec::new(),
            ) {
                Ok(pod) => pod,
                Err(error) => return Ok(refused(TrialStep::Open, error.to_string())),
            };
            let result = self.judged_run(&pod, &base, &run_id);
            return Ok(match self.replica.close(&pod) {
                Ok(()) => result,
                Err(error) => amended(result, "closing the pod", &error),
            });
        };
        let (suites, counted, files) =
            match self.counted_plan(session, run, config, plans, &base)? {
                Ok(planned) => planned,
                Err((step, detail)) => return Ok(refused(step, detail)),
            };
        let (extended, workspace) = self.extended(&base, &files)?;
        // The tally's broker makes this an `Agent` pod: the sandbox gives
        // a `Verify` pod none (ADR-042, D2; D12). Its scratch storage is
        // emptied as a `Verify` pod's is, so its runs see what a gate
        // pod's will (ADR-086, D1).
        let tally = self
            .tally
            .open()
            .map_err(|e| format!("opening the tally failed: {e}"))?;
        let pod = match self.replica.open(
            &layer,
            Phase::Agent,
            &WorkspaceBytes::new(workspace),
            vec![tally.broker.clone()],
        ) {
            Ok(pod) => pod,
            Err(error) => {
                self.close_tally(&tally)?;
                return Ok(refused(TrialStep::Open, error.to_string()));
            }
        };
        let seen = self.counted_run(&pod, &extended, &run_id, &suites, &counted);
        let closed = self.replica.close(&pod);
        // The tally is read once the pod is gone, so no execution can add a
        // line after it.
        let record = self.close_tally(&tally)?;
        let mut result = match seen {
            Ok((report, changes)) => {
                let (result, ran) = judge_counted(&suites, &counted, &report, &changes, &record);
                if run == 1 && matches!(result, TrialResult::Green { .. }) {
                    session.covered = Some((attempt, covered_of(&suites, &counted, &ran)));
                    session.overlap = Some((attempt, overlap_of(&counted, &ran)));
                }
                result
            }
            Err(result) => result,
        };
        if let Err(error) = closed {
            result = amended(result, "closing the pod", &error);
        }
        Ok(result)
    }

    /// The counted cases of run `run` (ADR-072, D13): the configuration's
    /// suites, every repository test file of the commit ([`test_files`])
    /// with the block of its runner under names and depths of its own
    /// ([`counted_layout`]) and one token per suite, each suite's from a
    /// fresh id ([`counted_tokens`], #303, ADR-082 D1), and the files to
    /// write into the commit: each test file with its block at the end,
    /// then the first suite's empty tokens; the later suites' are planted
    /// by [`Self::counted_run`]. Every token meets the tally-line bound and
    /// names no path of the commit. Run 0 is the prepare's: blocks under
    /// names of their own and no token. Every suite needs exactly one plan, whose runner
    /// the request holds templates for, and no plan may name a suite the
    /// configuration lacks. Nothing is left out: more files than
    /// [`MAX_COUNTED_FILES`] refuse the attempt when the configuration's
    /// suffixes add them, and fail the job when the runners' default names
    /// find that many alone; an entry no block can be put into
    /// ([`unreachable_test_files`]) refuses the attempt when only the
    /// suffixes route it, and fails the job when a default name finds it.
    /// The outer error is the runner's (`JobFailed`), the inner one refuses
    /// the run at its step.
    fn counted_plan(
        &self,
        session: &mut Session,
        run: u32,
        config: &ReplicaConfig,
        plans: &[SuitePlan],
        base: &CheckoutId,
    ) -> Result<Result<Planned, (TrialStep, String)>, String> {
        let check = |detail: String| Ok(Err((TrialStep::Check, detail)));
        if plans.len() > MAX_BUILD_SUITES {
            return check(format!(
                "the proposal has more than {MAX_BUILD_SUITES} plans: a configuration has at \
                 most {MAX_BUILD_SUITES} suites, one plan each"
            ));
        }
        if let Some(plan) = plans.iter().find(|p| plan_is_over(p)) {
            return check(format!(
                "the plan for the suite {:?} with the runner {:?} names a suite or a runner \
                 over {MAX_BUILD_NAME_BYTES} bytes",
                plan.suite, plan.runner
            ));
        }
        let suites = match self.replica.suites(config) {
            Ok(suites) => suites,
            Err(error) => return check(format!("the configuration's suites: {error}")),
        };
        if suites.len() > MAX_BUILD_SUITES {
            return check(format!(
                "the configuration has {} suites, more than the {MAX_BUILD_SUITES} a build \
                 logs",
                suites.len()
            ));
        }
        if let Some(info) = suites.iter().find(|s| s.name.len() > MAX_BUILD_NAME_BYTES) {
            return check(format!(
                "the configuration has the suite {:?}, a name over {MAX_BUILD_NAME_BYTES} bytes",
                cut_name(info.name.clone())
            ));
        }
        let runner_of = |plan: &SuitePlan| {
            session
                .runners
                .iter()
                .find(|r| r.name == plan.runner)
                .ok_or_else(|| format!("no templates for the runner {:?}", plan.runner))
        };
        let mut per_suite = Vec::with_capacity(suites.len());
        for info in &suites {
            let mut matching = plans.iter().filter(|p| p.suite == info.name);
            let plan = match (matching.next(), matching.next()) {
                (Some(plan), None) => plan,
                (None, _) => return check(format!("the suite {:?} has no plan", info.name)),
                (Some(_), Some(_)) => {
                    return check(format!("the suite {:?} has two plans", info.name));
                }
            };
            match runner_of(plan) {
                Ok(runner) => per_suite.push(runner),
                Err(detail) => return check(detail),
            }
        }
        if let Some(plan) = plans
            .iter()
            .find(|p| !suites.iter().any(|s| s.name == p.suite))
        {
            return check(format!("the configuration has no suite {:?}", plan.suite));
        }
        let by_plan: Vec<&RunnerPlants> = plans.iter().filter_map(|p| runner_of(p).ok()).collect();
        let listing = self
            .git
            .files(base)
            .map_err(|e| format!("listing the commit's files failed: {e}"))?;
        let (named_unreached, routed_unreached) = unreachable_test_files(
            &listing.others,
            &listing.links,
            &suites,
            &per_suite,
            &by_plan,
        );
        if let Some(path) = named_unreached.first() {
            return Err(format!(
                "the commit has {path:?}, a symlink, a gitlink or a file at a path no file can be \
                 cited at, which the runners' default test names find: no counted case can be put \
                 into it, so its execution could not be counted (ADR-072, D13)"
            ));
        }
        if let Some(path) = routed_unreached.first() {
            return check(format!(
                "the configuration's suffixes route {path:?}, a symlink, a gitlink or a file at a \
                 path no file can be cited at, which no counted case can be put into: route no \
                 such entry"
            ));
        }
        let listed = listing.files;
        let (found, named) = test_files(&listed, &suites, &per_suite, &by_plan);
        if named > MAX_COUNTED_FILES {
            return Err(format!(
                "the commit has {named} files the runners' default test names find, over the \
                 {MAX_COUNTED_FILES} test files a counted run can count (ADR-072, D13)"
            ));
        }
        if found.len() > MAX_COUNTED_FILES {
            return check(format!(
                "the configuration's suffixes and the runners' default test names give {} test \
                 files, over the {MAX_COUNTED_FILES} a counted run can count: route fewer files",
                found.len()
            ));
        }
        // One fresh id per suite (#303, ADR-082 D1); the first also names
        // the run's cases. The prepare's run plants no token and takes one.
        let ids: Vec<String> = (0..if run == 0 { 1 } else { suites.len().max(1) })
            .map(|_| hex(self.ids.run_id().as_str().as_bytes()))
            .collect();
        let unique = ids.first().cloned().unwrap_or_default();
        let mut used = BTreeSet::new();
        let mut counted = Vec::with_capacity(found.len());
        let mut blocks = Vec::with_capacity(found.len());
        let mut first_tokens = Vec::with_capacity(found.len());
        let mut read = Vec::new();
        for (n, test) in found.into_iter().enumerate() {
            let layout = counted_layout(&unique, n, &mut used);
            let mut bytes = match session.test_bytes.get(test.file.as_str()) {
                Some(bytes) => bytes.clone(),
                None => {
                    let bytes = self
                        .git
                        .read(base, &test.file)
                        .map_err(|e| format!("reading {:?} failed: {e}", test.file.as_str()))?
                        .ok_or_else(|| {
                            format!("the commit has no file {:?} to read", test.file.as_str())
                        })?;
                    read.push((String::from(test.file.as_str()), bytes.clone()));
                    bytes
                }
            };
            bytes.extend_from_slice(named_block(&test.runner.counted, &layout).as_bytes());
            blocks.push((test.file.clone(), bytes));
            let tokens = if run == 0 {
                Vec::new()
            } else {
                counted_tokens(test.file.as_str(), &test.name, run, &ids, n)?
            };
            let mut token_paths = Vec::with_capacity(tokens.len());
            for token in &tokens {
                let token_path = RelativePath::parse(&joined(&test.dir, token))
                    .map_err(|e| format!("the token {token:?} is no workspace path: {e:?}"))?;
                if listed.binary_search(&token_path).is_ok() {
                    return Err(format!(
                        "the commit has a file at the token path of {:?}",
                        test.file.as_str()
                    ));
                }
                token_paths.push(token_path);
            }
            // The first suite's tokens are in the commit; the others are
            // planted between the suites (`counted_run`).
            if let Some(first) = token_paths.first() {
                first_tokens.push((first.clone(), Vec::new()));
            }
            counted.push(Counted {
                place: test.place,
                routed: test.routed,
                file: test.file,
                full: layout.full(test.runner.names),
                suites: layout.suite_names(),
                names: layout.names,
                dir: test.dir,
                tokens,
                token_paths,
            });
        }
        session.test_bytes.extend(read);
        blocks.extend(first_tokens);
        Ok(Ok((suites, counted, blocks)))
    }

    /// The commit with `files` written into it ([`Git::with_files`]) and
    /// that checkout's snapshot: the workspace of an agent's prepare and
    /// counted runs (D13).
    fn extended(
        &self,
        base: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(CheckoutId, Vec<u8>), String> {
        let extended = self
            .git
            .with_files(base, files)
            .map_err(|e| format!("writing the counted cases into the commit failed: {e}"))?;
        let snapshot = self
            .git
            .snapshot(&extended)
            .map_err(|e| format!("the snapshot with the counted cases failed: {e}"))?;
        Ok((extended, snapshot))
    }

    /// Integrity A, the suites and integrity B in an open pod whose
    /// workspace is the commit with the run's counted cases and the first
    /// suite's tokens (`extended`): the report and every change from
    /// `extended`, or the run's refusal. The suites run one `Suite` call
    /// each, in the configuration's order, on the one run id, and before
    /// each suite but the first every file's token of that suite is
    /// planted in one call (#303, ADR-082 D1), so the block of a file the
    /// suite runs takes the suite's own token; a plant that fails refuses
    /// the run at `Planted`, a suite that fails at `Baseline`, and nothing
    /// runs after either. The report is the suites' runs in order, green
    /// when every one is. Integrity B admits additions only: a test file
    /// with its block, or a first suite's token, changed or removed is
    /// refused as any changed tracked file is, and so is a later suite's
    /// token that is not there as an added empty file after the last suite
    /// (one hidden and put back inside a suite is not seen, ADR-082 D2). A
    /// token or a mark is named in a detail only by its count, so no
    /// feedback carries a token's name.
    fn counted_run(
        &self,
        pod: &ReplicaPodId,
        extended: &CheckoutId,
        run: &RunId,
        suites: &[SuiteInfo],
        counted: &[Counted],
    ) -> Result<(TestReport, Vec<Change>), TrialResult> {
        let integrity = |detail: String| refused(TrialStep::Integrity, detail);
        match self.changes(pod, extended) {
            Ok(changes) if changes.is_empty() => {}
            Ok(changes) => {
                let paths = shown_paths(changes.iter().map(|c| c.path.as_str()), counted);
                return Err(integrity(format!(
                    "after setup and the data steps the workspace differs from the commit at {paths}"
                )));
            }
            Err(detail) => return Err(integrity(detail)),
        }
        let mut report = TestReport {
            runs: Vec::with_capacity(suites.len()),
            green: true,
        };
        for (k, info) in suites.iter().enumerate() {
            if k > 0 {
                let tokens: Vec<(RelativePath, Vec<u8>)> = counted
                    .iter()
                    .filter_map(|c| c.token_paths.get(k))
                    .map(|path| (path.clone(), Vec::new()))
                    .collect();
                if let Err(error) = self.replica.plant(pod, &tokens) {
                    return Err(refused(
                        TrialStep::Planted,
                        format!(
                            "planting the counted tokens of the suite {:?} failed: {}",
                            info.name,
                            hide_tokens(&error.to_string(), counted)
                        ),
                    ));
                }
            }
            let suite = Selection::Suite {
                suite: info.name.clone(),
            };
            let ran = self
                .replica
                .test(pod, run, &suite)
                .map_err(|error| refused(TrialStep::Baseline, error.to_string()))?;
            report.green &= ran.green;
            report.runs.extend(ran.runs);
        }
        let changes = self.changes(pod, extended).map_err(integrity)?;
        let touched: Vec<&str> = changes
            .iter()
            .filter(|c| c.before.is_some())
            .map(|c| c.path.as_str())
            .collect();
        if !touched.is_empty() {
            return Err(integrity(format!(
                "the baseline changed or removed tracked files: {}",
                shown_paths(touched.into_iter(), counted)
            )));
        }
        if let Some(detail) = later_tokens_problem(counted, &changes) {
            return Err(integrity(detail));
        }
        Ok((report, changes))
    }

    /// Integrity A, the baseline and integrity B in an open pod.
    fn judged_run(&self, pod: &ReplicaPodId, base: &CheckoutId, run: &RunId) -> TrialResult {
        let integrity = |detail: String| refused(TrialStep::Integrity, detail);
        match self.changes(pod, base) {
            Ok(changes) if changes.is_empty() => {}
            Ok(changes) => {
                let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
                return integrity(format!(
                    "after setup and the data steps the workspace differs from the commit at {paths:?}"
                ));
            }
            Err(detail) => return integrity(detail),
        }
        let report = match self.replica.test(pod, run, &Selection::Baseline) {
            Ok(report) => report,
            Err(error) => return refused(TrialStep::Baseline, error.to_string()),
        };
        if !report.green {
            return refused(TrialStep::Baseline, not_green(&report, &BTreeSet::new()));
        }
        let passed = report
            .runs
            .iter()
            .map(|r| {
                let n = r
                    .cases
                    .iter()
                    .filter(|c| c.outcome == CaseOutcome::Passed)
                    .count();
                (r.suite.clone(), u64::try_from(n).unwrap_or(u64::MAX))
            })
            .collect::<Vec<_>>();
        if let Some(detail) = passed_problem(&passed) {
            return refused(TrialStep::Baseline, detail);
        }
        match self.changes(pod, base) {
            Ok(changes) => {
                let touched: Vec<&str> = changes
                    .iter()
                    .filter(|c| c.before.is_some())
                    .map(|c| c.path.as_str())
                    .collect();
                if !touched.is_empty() {
                    return integrity(format!(
                        "the baseline changed or removed tracked files: {touched:?}"
                    ));
                }
            }
            Err(detail) => return integrity(detail),
        }
        TrialResult::Green { passed }
    }

    /// Every change from the commit to the pod's workspace, as the patch
    /// policy's input describes it: `Git::diff` of the exported workspace,
    /// applied to the commit, then `Git::patch_between`. A path that is
    /// not UTF-8 fails closed.
    fn changes(&self, pod: &ReplicaPodId, base: &CheckoutId) -> Result<Vec<Change>, String> {
        let workspace = self
            .replica
            .export(pod)
            .map_err(|e| format!("exporting the workspace failed: {e}"))?;
        let diff = self
            .git
            .diff(base, &workspace)
            .map_err(|e| format!("diffing the workspace failed: {e}"))?;
        if diff.is_empty() {
            return Ok(Vec::new());
        }
        let applied = self
            .git
            .apply(base, &diff)
            .map_err(|e| format!("applying the workspace's diff failed: {e}"))?;
        match self.git.patch_between(base, &applied) {
            Ok(Ok(patch)) => Ok(patch.changes),
            Ok(Err(path)) => Err(format!(
                "the workspace holds a path that is not UTF-8 ({path:?})"
            )),
            Err(e) => Err(format!("describing the workspace failed: {e}")),
        }
    }

    /// `ProbeChecks` (ADR-080, D5): the layer's declared checks, then,
    /// when there are any, the places from the commit and pods L and T
    /// through [`Replica::probe_checks`], one at a time, each on the
    /// commit's snapshot with every place's lint or type plant. No check
    /// declared opens no pod; no place opens none either, and J8 refuses
    /// every check. A pod whose call fails, or whose runs or skips are not
    /// what was asked ([`probe_problem`]), is `Refused` for every declared
    /// check. What the probe cannot do without the runner (the layer, the
    /// commit, the configuration's suites or runner paths, a read of a
    /// place) fails the step.
    fn probe(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let layer = Self::layer(session, attempt)?;
        let commands = self
            .replica
            .check_commands(&layer)
            .map_err(|e| format!("the configuration's check commands: {e}"))?;
        let listed = self
            .replica
            .code_checks(&layer)
            .map_err(|e| format!("the configuration's code checks: {e}"))?;
        let checks: Vec<CodeCheck> = commands.iter().map(|c| c.check).collect();
        let ordered = CodeCheck::ALL
            .into_iter()
            .filter(|c| checks.contains(c))
            .collect::<Vec<_>>();
        if checks != listed || checks != ordered {
            return Err(format!(
                "the replica lists the code checks {listed:?} and their commands as {checks:?}, \
                 not each once, lint first"
            ));
        }
        let declared: Vec<DeclaredCheck> = commands
            .iter()
            .map(|c| DeclaredCheck {
                check: c.check,
                after_setup: c.after_setup,
            })
            .collect();
        session.probed = Some((attempt, commands));
        let none = |declared: Vec<DeclaredCheck>, places: Vec<String>| Produced::Probed {
            declared,
            places,
            skipped_l: Vec::new(),
            skipped_t: Vec::new(),
            observations: Vec::new(),
        };
        if declared.is_empty() {
            return Ok(none(declared, Vec::new()));
        }
        let (base, workspace) = self.base(session)?;
        let tree = self
            .git
            .files(&base)
            .map_err(|e| format!("listing the commit's files failed: {e}"))?;
        let suites = self
            .replica
            .suites(&config)
            .map_err(|e| format!("the configuration's suites: {e}"))?;
        let runner_paths = self
            .replica
            .runner_paths(&layer)
            .map_err(|e| format!("the configuration's runner paths: {e}"))?;
        let found = candidates(&tree, &checks, &suites, &runner_paths);
        // A fresh id draws the places, so no proposal can know them
        // (ADR-080, D1).
        let id = hex(self.ids.run_id().as_str().as_bytes());
        let drawn = places(&found.files, &id, |path| self.git.read(&base, path))
            .map_err(|e| format!("reading a place of the probe failed: {e}"))?;
        let names: Vec<String> = drawn
            .iter()
            .map(|p| String::from(p.path.as_str()))
            .collect();
        if drawn.is_empty() {
            return Ok(none(declared, names));
        }
        let mut observations = Vec::new();
        let mut skipped: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        for (k, pod) in ProbePod::ALL.into_iter().enumerate() {
            let plant = match pod {
                ProbePod::L => CodeCheck::Lint,
                ProbePod::T => CodeCheck::Typecheck,
            };
            let files = probe_files(&drawn, plant);
            let probed = self
                .replica
                .probe_checks(&layer, &WorkspaceBytes::new(workspace.clone()), &files)
                .map_err(|e| format!("the probe pod {pod:?} failed: {e}"))
                .and_then(|probed| match probe_problem(&declared, &names, &probed) {
                    Some(detail) => Err(format!("the probe pod {pod:?} {detail}")),
                    None => Ok(probed),
                });
            match probed {
                Ok(probed) => {
                    skipped[k] = probed
                        .skipped
                        .iter()
                        .map(|p| String::from(p.as_str()))
                        .collect();
                    observations.extend(probed.runs.into_iter().map(|run| ProbeObservation {
                        check: run.check,
                        pod,
                        run: ProbeRun::Ran {
                            status: run.status,
                            outcome: run.outcome,
                            tail: probe_text(run.tail),
                        },
                    }));
                }
                Err(detail) => {
                    let detail = probe_text(detail);
                    observations.extend(declared.iter().map(|d| ProbeObservation {
                        check: d.check,
                        pod,
                        run: ProbeRun::Refused {
                            detail: detail.clone(),
                        },
                    }));
                }
            }
        }
        let [skipped_l, skipped_t] = skipped;
        Ok(Produced::Probed {
            declared,
            places: names,
            skipped_l,
            skipped_t,
            observations,
        })
    }

    /// `Plant` (ADR-072, D7, D9): per plant group ([`Self::spot_groups`],
    /// #303, ADR-082 D3), pod P1 with the group's P1 files and their six
    /// runs each, pod P2 with its P2 files and their three, then the
    /// layer's release. Without overlap there is one group, every suite.
    /// Before each P1 run a fresh token is planted beside the
    /// plant file, numbered over the pod (part 3's review run 2), and after
    /// a run whose report gives the flaky case failed the workspace must
    /// hold that token's mark (review run 3). A plan that
    /// cannot be planted, a pod that cannot be opened or planted, a mark
    /// that is missing, and a close or release that fails each turn the
    /// runs they concern into runs that satisfy no rule.
    fn plants(
        &self,
        session: &mut Session,
        attempt: u32,
        reference: &EvidenceRef,
        plans: &[SuitePlan],
        crash_codes: CrashCodes,
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        let layer = Self::layer(session, attempt)?;
        let (base, workspace) = self.base(session)?;
        let mut observations = Vec::new();
        let refuse = |observations: &mut Vec<PlantObservation>,
                      suite: &str,
                      pod: PlantPod,
                      selections: &[PlantSelection],
                      detail: &str| {
            for selection in selections {
                observations.push(PlantObservation {
                    suite: String::from(suite),
                    pod,
                    selection: *selection,
                    run: PlantRun::Refused {
                        detail: plant_detail(String::from(detail)),
                    },
                });
            }
        };
        let suites = self.replica.suites(&config);
        // One place per suite among those its counted file ran in, chosen by
        // a fresh id (D13): P1 and P2 plant there.
        let place_id = hex(self.ids.run_id().as_str().as_bytes());
        let mut spots = Vec::new();
        for plan in plans {
            match self.spot(session, attempt, &suites, plan, &place_id) {
                Ok(spot) => spots.push(spot),
                Err(detail) => {
                    refuse(
                        &mut observations,
                        &plan.suite,
                        PlantPod::PassFail,
                        &P1_RUNS,
                        &detail,
                    );
                    refuse(
                        &mut observations,
                        &plan.suite,
                        PlantPod::Unhandled,
                        &P2_RUNS,
                        &detail,
                    );
                }
            }
        }
        let token_ids = || hex(self.ids.run_id().as_str().as_bytes());
        let groups = Self::spot_groups(session, attempt, &suites, &spots);
        for (g, group) in groups.iter().enumerate() {
            let spots: Vec<&PlantSpot<'_>> = group.iter().filter_map(|i| spots.get(*i)).collect();
            for pod_kind in [PlantPod::PassFail, PlantPod::Unhandled] {
                let selections: &[PlantSelection] = match pod_kind {
                    PlantPod::PassFail => &P1_RUNS,
                    // The loop takes P1 and P2 only; P3 is `guard_pod`.
                    PlantPod::Unhandled | PlantPod::Guard(_) => &P2_RUNS,
                };
                let start = observations.len();
                let kind = match pod_kind {
                    PlantPod::PassFail => "p1",
                    PlantPod::Unhandled | PlantPod::Guard(_) => "p2",
                };
                // The first group's pods keep the names they had before groups
                // (#303); a later group's carry its number.
                let tag = match g {
                    0 => String::from(kind),
                    g => format!("{kind}-g{g}"),
                };
                // P1 takes the tally's broker, and so is an `Agent` pod: the
                // sandbox gives a `Verify` pod none (ADR-042, D2; D12); its
                // scratch storage is emptied as a `Verify` pod's is
                // (ADR-086, D1). P2's case reports nothing and stays
                // `Verify`.
                let tally = match pod_kind {
                    PlantPod::PassFail => Some(
                        self.tally
                            .open()
                            .map_err(|e| format!("opening the tally failed: {e}"))?,
                    ),
                    PlantPod::Unhandled | PlantPod::Guard(_) => None,
                };
                let (phase, brokers) = match &tally {
                    Some(t) => (Phase::Agent, vec![t.broker.clone()]),
                    None => (Phase::Verify, Vec::new()),
                };
                let pod = match self.replica.open(
                    &layer,
                    phase,
                    &WorkspaceBytes::new(workspace.clone()),
                    brokers,
                ) {
                    Ok(pod) => pod,
                    Err(error) => {
                        let detail = format!("opening the {tag} pod failed: {error}");
                        for spot in &spots {
                            refuse(
                                &mut observations,
                                &spot.suite,
                                pod_kind,
                                selections,
                                &detail,
                            );
                        }
                        if let Some(t) = &tally {
                            self.close_tally(t)?;
                        }
                        continue;
                    }
                };
                // Each P1 observation that a token was planted for, by index.
                let mut counted: Vec<(usize, String)> = Vec::new();
                let files: Vec<(RelativePath, Vec<u8>)> = spots
                    .iter()
                    .map(|spot| {
                        let text = match pod_kind {
                            PlantPod::PassFail => &spot.runner.pass_fail,
                            PlantPod::Unhandled | PlantPod::Guard(_) => &spot.runner.unhandled,
                        };
                        (spot.file.clone(), text.as_bytes().to_vec())
                    })
                    .collect();
                if let Err(error) = self.replica.plant(&pod, &files) {
                    let detail = format!("planting the {tag} files failed: {error}");
                    for spot in &spots {
                        refuse(
                            &mut observations,
                            &spot.suite,
                            pod_kind,
                            selections,
                            &detail,
                        );
                    }
                } else {
                    let run = RunId::new(format!("{}-a{attempt}-{tag}", session.build));
                    let mut tokens = 0u32;
                    for spot in &spots {
                        for selection in selections {
                            let token = if pod_kind == PlantPod::PassFail {
                                tokens = tokens.saturating_add(1);
                                match self.plant_token(&pod, spot, tokens, &token_ids()) {
                                    Ok(token) => Some(token),
                                    Err(detail) => {
                                        refuse(
                                            &mut observations,
                                            &spot.suite,
                                            pod_kind,
                                            &[*selection],
                                            &detail,
                                        );
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            let chosen = match selection {
                                PlantSelection::Suite => Selection::Suite {
                                    suite: spot.suite.clone(),
                                },
                                PlantSelection::Single(case) => Selection::Single {
                                    file: spot.file.clone(),
                                    name: spot.runner.names.of(case.suites(), case.name()),
                                },
                                PlantSelection::File => Selection::File {
                                    file: spot.file.clone(),
                                },
                            };
                            let mut observed = plant_run(
                                self.replica.test(&pod, &run, &chosen),
                                spot.runner.names,
                                &chosen,
                                &[],
                            );
                            if let Some((_, mark)) =
                                token.as_ref().filter(|_| reports_flaky_failed(&observed))
                            {
                                observed = self.marked(&pod, &base, mark).map_or_else(
                                    |detail| PlantRun::Refused {
                                        detail: plant_detail(detail),
                                    },
                                    |()| observed,
                                );
                            }
                            if let Some((name, _)) = token {
                                counted.push((observations.len(), name));
                            }
                            observations.push(PlantObservation {
                                suite: spot.suite.clone(),
                                pod: pod_kind,
                                selection: *selection,
                                run: observed,
                            });
                        }
                    }
                }
                if let Err(error) = self.replica.close(&pod) {
                    void(
                        &mut observations[start..],
                        &format!("closing the {tag} pod failed: {error}"),
                    );
                }
                // The tally is read once the pod is gone, so no execution can
                // add a line after it.
                if let Some(t) = &tally {
                    let record = self.close_tally(t)?;
                    for (index, token) in counted {
                        if let Some(o) = observations.get_mut(index) {
                            o.run = tallied(
                                core::mem::replace(&mut o.run, PlantRun::NoReport),
                                &token,
                                &record,
                            );
                        }
                    }
                }
            }
        }
        // P3 (ADR-105): one pod per spot whose runner has guard plants,
        // after P1 and P2, so a guard pod never shares a pod with them.
        let mut guarded = Vec::new();
        let guard_spots: Vec<&PlantSpot<'_>> =
            spots.iter().filter(|s| s.runner.guard.is_some()).collect();
        if !guard_spots.is_empty() {
            let listing = self
                .git
                .files(&base)
                .map_err(|e| format!("listing the commit's files failed: {e}"))?;
            for spot in guard_spots {
                guarded.push(spot.suite.clone());
                self.guard_pod(
                    session,
                    attempt,
                    crash_codes,
                    &layer,
                    &workspace,
                    &suites,
                    &listing,
                    spot,
                    &mut observations,
                )?;
            }
        }
        session.layer = None;
        if let Err(error) = self.replica.release(&layer) {
            session.cleanup.push(format!(
                "releasing the prepared layer {:?} failed: {error}",
                layer.as_str()
            ));
            void(
                &mut observations,
                &format!("releasing the prepared layer failed: {error}"),
            );
        }
        // After `tallied` and `void`, which read the whole runs (D10).
        for o in &mut observations {
            o.run = logged_plant_run(core::mem::replace(&mut o.run, PlantRun::NoReport));
        }
        Ok(Produced::Plants(observations, guarded))
    }

    /// P3 for one spot (ADR-105): a `Verify` pod without a broker, the six
    /// guard files planted once beside the spot's plant file under its
    /// suffix, then the twelve runs of [`REQUIRED_GUARD`] in order, each
    /// armed run after the token of its armed file, which holds the run's
    /// code of `crash_codes`, the code the crash plant dies with in it
    /// ([`CrashCodes::at`]: 1 in R3, drawn in R6 and R10). Every run's
    /// observation is recorded; a place the files cannot take, a pod that
    /// does not open, files or a token that cannot be planted refuse the
    /// runs they keep from running, and a pod that does not close voids
    /// them. Only a failure of the runner's own (none here) is an `Err`.
    #[allow(clippy::too_many_arguments)]
    fn guard_pod(
        &self,
        session: &Session,
        attempt: u32,
        crash_codes: CrashCodes,
        layer: &PreparedId,
        workspace: &[u8],
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        listing: &TreeFiles,
        spot: &PlantSpot<'_>,
        observations: &mut Vec<PlantObservation>,
    ) -> Result<(), String> {
        let refuse_from = |observations: &mut Vec<PlantObservation>, from: usize, detail: &str| {
            for (pod, selection) in REQUIRED_GUARD.iter().skip(from) {
                observations.push(PlantObservation {
                    suite: spot.suite.clone(),
                    pod: *pod,
                    selection: *selection,
                    run: PlantRun::Refused {
                        detail: plant_detail(String::from(detail)),
                    },
                });
            }
        };
        let Some(guard) = &spot.runner.guard else {
            return Ok(());
        };
        let files = match guard_places(spot, suites, listing) {
            Ok(files) => files,
            Err(detail) => {
                refuse_from(observations, 0, &detail);
                return Ok(());
            }
        };
        let tag = format!("p3-{}", spot.suite);
        let pod = match self.replica.open(
            layer,
            Phase::Verify,
            &WorkspaceBytes::new(workspace.to_vec()),
            Vec::new(),
        ) {
            Ok(pod) => pod,
            Err(error) => {
                refuse_from(
                    observations,
                    0,
                    &format!("opening the guard pod failed: {error}"),
                );
                return Ok(());
            }
        };
        let start = observations.len();
        let planted: Vec<(RelativePath, Vec<u8>)> = files
            .iter()
            .zip(&guard.files)
            .map(|(path, text)| (path.clone(), text.as_bytes().to_vec()))
            .collect();
        if let Err(error) = self.replica.plant(&pod, &planted) {
            refuse_from(
                observations,
                0,
                &format!("planting the guard files failed: {error}"),
            );
        } else {
            let run = RunId::new(format!("{}-a{attempt}-{tag}", session.build));
            // The files whose failure carries the guard's sentence for a
            // plant (ADR-105, D8), in [`GUARD_FILES`] order.
            let armed_files = [
                (&files[1], PlantCase::Crash),
                (&files[2], PlantCase::Idle),
                (&files[3], PlantCase::Late),
            ];
            for (k, (pod_kind, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
                let PlantPod::Guard(arm) = pod_kind else {
                    continue;
                };
                let armed = guard_file_of(arm);
                if let Some(at) = armed {
                    let n = u32::try_from(k).unwrap_or(u32::MAX).saturating_add(1);
                    let unique = hex(self.ids.run_id().as_str().as_bytes());
                    if let Err(detail) = self.guard_token(
                        &pod,
                        &files[at],
                        n,
                        &unique,
                        suites,
                        crash_codes.at(selection),
                    ) {
                        refuse_from(observations, k, &detail);
                        break;
                    }
                }
                // R9 to R12 select a case by its own name in the armed
                // file (the guard file for R9), so the single-test command
                // gets a name, not the `File` selection's catch-all: a
                // top-level one in R9 and R11, one below the guard suite in
                // R10 and R12 (review run 2 of #385).
                let file = files[armed.unwrap_or(0)].clone();
                let chosen = match selection {
                    PlantSelection::File => Selection::File { file },
                    PlantSelection::Single(case) => Selection::Single {
                        file,
                        name: spot.runner.names.of(case.suites(), case.name()),
                    },
                    PlantSelection::Suite => Selection::Suite {
                        suite: spot.suite.clone(),
                    },
                };
                let observed = plant_run(
                    self.replica.test(&pod, &run, &chosen),
                    spot.runner.names,
                    &chosen,
                    &armed_files,
                );
                observations.push(PlantObservation {
                    suite: spot.suite.clone(),
                    pod: pod_kind,
                    selection,
                    run: observed,
                });
            }
        }
        if let Err(error) = self.replica.close(&pod) {
            void(
                &mut observations[start..],
                &format!("closing the {tag} pod failed: {error}"),
            );
        }
        Ok(())
    }

    /// Plants the token of run `n` beside the guard file `file`
    /// ([`guard_token_path`]), holding the run's crash code `crash_code` in
    /// ASCII digits ([`CrashCodes::at`]): the crash plant dies with that
    /// code (ADR-105, D8), and the other plants do not read it.
    fn guard_token(
        &self,
        pod: &ReplicaPodId,
        file: &RelativePath,
        n: u32,
        unique: &str,
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        crash_code: u8,
    ) -> Result<(), String> {
        let path = guard_token_path(file, n, unique, suites.as_deref().unwrap_or_default())?;
        let code = format!("{crash_code}").into_bytes();
        self.replica
            .plant(pod, &[(path.clone(), code)])
            .map_err(|e| format!("planting the guard token {:?} failed: {e}", path.as_str()))
    }

    /// The plant groups of `spots` (#303, ADR-082 D3), as indices into
    /// `spots`: the configuration's suites grouped by [`plant_groups`]
    /// over the pairs the attempt's trial saw overlap ([`overlap_of`]) and
    /// the pairs where a suite's plant file ends with a suffix the other
    /// suite declares, each group with the spots of its suites; groups
    /// without a spot are left out. With no spot at all, one group without
    /// one, so the pods open as before.
    fn spot_groups(
        session: &Session,
        attempt: u32,
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        spots: &[PlantSpot<'_>],
    ) -> Vec<Vec<usize>> {
        let suites = suites.as_deref().unwrap_or_default();
        let index = |spot: &PlantSpot<'_>| suites.iter().position(|s| s.name == spot.suite);
        let mut edges = match &session.overlap {
            Some((a, edges)) if *a == attempt => edges.clone(),
            _ => BTreeSet::new(),
        };
        for spot in spots {
            let Some(t) = index(spot) else {
                continue;
            };
            for (u, other) in suites.iter().enumerate() {
                if u != t
                    && other
                        .suffixes
                        .iter()
                        .any(|x| spot.name.ends_with(x.as_str()))
                {
                    edges.insert((u.min(t), u.max(t)));
                }
            }
        }
        let mut groups: Vec<Vec<usize>> = plant_groups(suites.len(), &edges)
            .into_iter()
            .map(|group| {
                (0..spots.len())
                    .filter(|i| {
                        spots
                            .get(*i)
                            .and_then(index)
                            .is_some_and(|k| group.contains(&k))
                    })
                    .collect::<Vec<usize>>()
            })
            .filter(|group| !group.is_empty())
            .collect();
        if groups.is_empty() {
            groups.push(Vec::new());
        }
        groups
    }

    /// Where a plan's files go (ADR-072, D13): one of the places of its
    /// suite, the directory and suffix of a test file it routes whose
    /// counted cases ran in the trial, chosen by `id`, so the plant file
    /// sits beside the repository's tests of the suite under their suffix;
    /// its runner must be one the request holds templates for.
    fn spot<'r>(
        &self,
        session: &'r Session,
        attempt: u32,
        suites: &Result<Vec<SuiteInfo>, ReplicaError>,
        plan: &SuitePlan,
        id: &str,
    ) -> Result<PlantSpot<'r>, String> {
        let suites = suites
            .as_ref()
            .map_err(|e| format!("the configuration's suites: {e}"))?;
        if !suites.iter().any(|s| s.name == plan.suite) {
            return Err(format!("the configuration has no suite {:?}", plan.suite));
        }
        let runner = session
            .runners
            .iter()
            .find(|r| r.name == plan.runner)
            .ok_or_else(|| format!("no templates for the runner {:?}", plan.runner))?;
        let covered = match &session.covered {
            Some((a, covered)) if *a == attempt => covered
                .iter()
                .find(|(suite, _)| *suite == plan.suite)
                .map(|(_, list)| list.as_slice())
                .unwrap_or_default(),
            _ => &[],
        };
        let at = pick(&[id.as_bytes(), plan.suite.as_bytes()], covered.len());
        let place = covered.get(at).ok_or_else(|| {
            format!(
                "the suite {:?} has no place for its plant files: none of the test files it \
                 routes ran in the trial where `boneli-plant` with their suffix would be no \
                 file of the commit and would route to the suite",
                plan.suite
            )
        })?;
        let name = place.name();
        let file = RelativePath::parse(&joined(&place.dir, &name)).map_err(|e| {
            format!(
                "the plant file in {:?} is no workspace path: {e:?}",
                place.dir
            )
        })?;
        Ok(PlantSpot {
            suite: plan.suite.clone(),
            dir: place.dir.clone(),
            name,
            file,
            runner,
        })
    }

    /// Plants the `n`-th token of the pod beside the spot's plant file and
    /// gives its name and the path of its mark.
    fn plant_token(
        &self,
        pod: &ReplicaPodId,
        spot: &PlantSpot<'_>,
        n: u32,
        unique: &str,
    ) -> Result<(String, String), String> {
        let name = plant_token(&spot.name, n, unique)
            .ok_or_else(|| format!("no token name for run {n} of the pod"))?;
        // Its longest tally line, `<name> snapshot`, must reach the runner
        // whole (D12).
        let longest = name.len() + 1 + tally_word(PlantCase::Snapshot).len();
        if longest > MAX_TALLY_LINE_BYTES {
            return Err(format!(
                "the token {name:?} makes a {longest}-byte tally line, over the \
                 {MAX_TALLY_LINE_BYTES}-byte tally line bound"
            ));
        }
        let token = joined(&spot.dir, &name);
        let path = RelativePath::parse(&token)
            .map_err(|e| format!("the token {token:?} is no workspace path: {e:?}"))?;
        self.replica
            .plant(pod, &[(path, Vec::new())])
            .map_err(|e| format!("planting the token {token:?} failed: {e}"))?;
        Ok((name, format!("{token}{PLANT_TOKEN_MARK}")))
    }

    /// Ends a tally session; a failure is the runner's (`JobFailed`).
    fn close_tally(&self, session: &TallySession) -> Result<TallyRecord, String> {
        self.tally
            .close(session)
            .map_err(|e| format!("closing the tally failed: {e}"))
    }

    /// The pod's workspace holds `mark` (review run 3 of #267): the flaky
    /// case ran on the workspace itself, not on a copy of it.
    fn marked(&self, pod: &ReplicaPodId, base: &CheckoutId, mark: &str) -> Result<(), String> {
        let changes = self.changes(pod, base)?;
        if changes.iter().any(|c| c.path == mark && c.after.is_some()) {
            Ok(())
        } else {
            Err(format!(
                "after the run the workspace holds no {mark:?}: the planted flaky case did not \
                 mark this run's token in the pod's workspace (a run on a copy of it, a case \
                 that did not run, or a mark the repository ignores)"
            ))
        }
    }

    /// `Adopt` (ADR-072, D5; ADR-080, D6): the runner's minimums and egress
    /// and the checks the probe kept written into the configuration, which
    /// is stored as evidence.
    fn adoption(
        &self,
        session: &mut Session,
        reference: &EvidenceRef,
        minimums: Vec<(String, u64)>,
        egress: Vec<String>,
        checks: Vec<CodeCheck>,
    ) -> Result<Produced, String> {
        let config = self.config(session, reference)?;
        // Only the checks the probe kept (ADR-080, D6): `adopt` drops
        // every other declared one from the configuration.
        let adoption = Adoption {
            minimums,
            egress,
            checks,
        };
        let adopted = self
            .replica
            .adopt(&config, &adoption)
            .map_err(|e| format!("adopting the configuration failed: {e}"))?;
        let stored = self
            .put(&adopted.bytes)
            .map_err(|e| format!("storing the adopted configuration failed: {e}"))?;
        session.adopted = Some(adopted);
        Ok(Produced::Adopted(stored))
    }

    /// `Evidence::put`, refusing a reference over
    /// [`MAX_EVIDENCE_REF_BYTES`], which a build log does not keep (D10).
    fn put(&self, bytes: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        let reference = self.evidence.put(bytes)?;
        let n = reference.as_str().len();
        if n > MAX_EVIDENCE_REF_BYTES {
            return Err(EvidenceError::Unavailable {
                detail: format!(
                    "the evidence store issued a reference of {n} bytes, over the \
                     {MAX_EVIDENCE_REF_BYTES} a build log keeps (ADR-072, D10)"
                ),
            });
        }
        Ok(reference)
    }

    fn load(&self, what: &str, reference: &EvidenceRef) -> Result<Vec<u8>, String> {
        self.evidence
            .get(reference)
            .map_err(|error| format!("loading {what} failed: {error}"))
    }
}

/// The word a planted case reports to the tally with (D12): the last word
/// of its name, `pass`, `fail`, `flaky`, `snapshot` or `unhandled`.
pub fn tally_word(case: PlantCase) -> &'static str {
    let name = case.name();
    name.rsplit(' ').next().unwrap_or(name)
}

/// A P1 run as the tally saw it (D12): every planted case the report
/// holds as run (passed, failed or errored) reported exactly once for the
/// run's `token`, and no case more than once. Anything else, and a record
/// that dropped lines, turns a run with a report into a refused one; a run
/// without one is left as it is.
fn tallied(run: PlantRun, token: &str, record: &TallyRecord) -> PlantRun {
    let PlantRun::Ran { cases, .. } = &run else {
        return run;
    };
    let refused = |detail: String| PlantRun::Refused {
        detail: plant_detail(detail),
    };
    if !record.complete {
        return refused(format!(
            "the tally's record is incomplete (it dropped lines), so the executions of this \
             run's planted cases (token {token:?}) cannot be counted"
        ));
    }
    for case in [
        PlantCase::Pass,
        PlantCase::Fail,
        PlantCase::Flaky,
        PlantCase::Snapshot,
    ] {
        let want = format!("{token} {}", tally_word(case));
        let n = record.lines.iter().filter(|l| **l == want).count();
        if n > 1 {
            return refused(format!(
                "the planted case {:?} ran {n} times in this run (token {token:?}): the command \
                 retried or reran it, which would also retry a failing repository test",
                case.name()
            ));
        }
        let claimed = cases.iter().any(|(c, o)| {
            *c == case
                && matches!(
                    o,
                    PlantedOutcome::Passed | PlantedOutcome::Failed | PlantedOutcome::Errored
                )
        });
        if claimed && n == 0 {
            return refused(format!(
                "the report holds the planted case {:?} as run, but it never reported to the \
                 tally for this run's token {token:?}: it did not run in the pod, or the command \
                 cut it off its socket",
                case.name()
            ));
        }
    }
    run
}

/// Whether a case name is one of the planted cases' (ADR-072, D7), as a
/// report of any form names it ([`planted_case_name`]), or
/// one of `own`, the counted cases' names of the run (D13).
fn is_planted(name: &str, own: &BTreeSet<&str>) -> bool {
    planted_case_name(name) || own.contains(name)
}

/// Whether `name` is a planted case's name as a report of any form of
/// [`ReportNames`] gives it below its suites ([`PlantCase::suites`]): at
/// the top level its own name, or a space and its own name (ADR-096, D6).
fn planted_case_name(name: &str) -> bool {
    PlantCase::ALL.iter().any(|case| {
        [ReportNames::Joined, ReportNames::Spaced]
            .iter()
            .any(|form| form.of(case.suites(), case.name()) == name)
    })
}

/// A counted run judged (ADR-072, D13, J7) cell by cell, a cell being a
/// test file and a suite (#303, ADR-082 D2), with the cells whose counted
/// cases ran. Every line is attributed by its token, which names the file
/// and the suite ([`token_cells`]), never by the report. Refused as
/// `Planted` when the tally's record dropped lines; a line is a file's
/// [`COUNTED_IMPORTED`] (the file was evaluated in another file's
/// process); a line names no token of the run or no word of a block (a
/// copy of the workspace made before the run sends those); a cell's eight
/// words (its load and its seven cases) were not each sent once, or all
/// none (a suite that does not run the file); a suite's report does not
/// hold each counted case of a file whose cell ran exactly once (by its
/// own name or its full name, [`Layout::full`]), and none of a file whose
/// cell did not, the pass case passed and the others failed or errored;
/// the report holds a P1 or P2 case; a suite's report holds no counted
/// case, so none of its files ran; a cell that ran left a mark of its own
/// token missing; or a suite with a counted failure exited 0. Then refused
/// as `Baseline` when a repository case failed or errored, a suite did not
/// exit with a code, or a suite passed fewer repository cases than its
/// `min_passed`. Otherwise green, with every suite's repository passes
/// only, so no counted case reaches a minimum (D5).
fn judge_counted(
    suites: &[SuiteInfo],
    counted: &[Counted],
    report: &TestReport,
    changes: &[Change],
    record: &TallyRecord,
) -> (TrialResult, Vec<(usize, usize)>) {
    let planted = |detail: String| (refused(TrialStep::Planted, detail), Vec::new());
    if !record.complete {
        return planted(String::from(
            "the tally's record is incomplete (it dropped lines), so the executions of the \
             counted cases cannot be counted",
        ));
    }
    let cells = token_cells(counted);
    let mut sent = vec![vec![[0_usize; COUNTED_WORDS.len()]; suites.len()]; counted.len()];
    for line in &record.lines {
        let of_run = line
            .split_once(' ')
            .and_then(|(token, word)| Some((*cells.get(token)?, word)));
        if let Some(((file, _), COUNTED_IMPORTED)) = of_run {
            let file = counted.get(file).map_or("", |c| c.file.as_str());
            return planted(format!(
                "the tally holds the line {line:?}: the test file {file:?} was evaluated in a \
                 process whose entry is another file (imported, preloaded or run through a \
                 wrapper), where its execution cannot be counted"
            ));
        }
        let known = of_run.and_then(|(cell, word)| {
            let word = COUNTED_WORDS.iter().position(|w| *w == word)?;
            Some((cell, word))
        });
        let Some(((file, suite), word)) = known else {
            return planted(format!(
                "the tally holds the line {line:?}, which names no token of the run or no word \
                 of a counted block: a copy of the workspace made before the run, or a block \
                 that did not find its own file, sent it"
            ));
        };
        if let Some(count) = sent
            .get_mut(file)
            .and_then(|s| s.get_mut(suite))
            .and_then(|s| s.get_mut(word))
        {
            *count += 1;
        }
    }
    let mut ran = Vec::new();
    for (i, file) in counted.iter().enumerate() {
        for (k, info) in suites.iter().enumerate() {
            let counts = sent
                .get(i)
                .and_then(|s| s.get(k))
                .copied()
                .unwrap_or_default();
            if counts.iter().all(|n| *n == 0) {
                continue;
            }
            if counts.iter().all(|n| *n == 1) {
                ran.push((i, k));
                continue;
            }
            let wrong: Vec<String> = COUNTED_WORDS
                .iter()
                .zip(counts)
                .filter(|(_, n)| *n != 1)
                .map(|(word, n)| match *word {
                    COUNTED_LOAD => format!("its load ran {n} times"),
                    word => format!("its {word} case ran {n} times"),
                })
                .collect();
            return planted(format!(
                "the counted cases of the test file {:?} did not each run once: {} in the suite \
                 {:?}; the command reran, retried or filtered them, which would also rerun a \
                 failing repository test, or cut a case off its socket",
                file.file.as_str(),
                wrong.join(", "),
                info.name
            ));
        }
    }
    let all = || report.runs.iter().flat_map(|r| r.cases.iter());
    let of_suite = |name: &str, file: &Counted, k: usize| {
        report
            .runs
            .iter()
            .filter(|r| r.suite == name)
            .flat_map(|r| r.cases.iter())
            .filter(|c| file.is_case(k, &c.name))
            .count()
    };
    for (i, file) in counted.iter().enumerate() {
        for (k, name) in file.names.iter().enumerate() {
            let mut wanted = 0;
            for (s, info) in suites.iter().enumerate() {
                let want = usize::from(ran.contains(&(i, s)));
                wanted += want;
                let n = of_suite(&info.name, file, k);
                if n != want {
                    return planted(format!(
                        "the report holds the counted case {name:?} of {:?} {n} times, where its \
                         tally lines say {want} in the suite {:?}",
                        file.file.as_str(),
                        info.name
                    ));
                }
            }
            let of: Vec<&TestCase> = all().filter(|c| file.is_case(k, &c.name)).collect();
            if of.len() != wanted {
                return planted(format!(
                    "the report holds the counted case {name:?} of {:?} {} times, where its \
                     tally lines say {wanted}",
                    file.file.as_str(),
                    of.len()
                ));
            }
            let sound = |c: &&TestCase| match k {
                0 => c.outcome == CaseOutcome::Passed,
                _ => matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored),
            };
            if let Some(case) = of.iter().find(|c| !sound(c)) {
                return planted(format!(
                    "the report gives the counted case {name:?} of {:?} {:?}: a retry or a \
                     rerun inside the run changed it, or the command reports what did not run",
                    case.file, case.outcome
                ));
            }
        }
    }
    if let Some(other) = all()
        .map(|c| c.name.as_str())
        .find(|n| planted_case_name(n))
    {
        return planted(format!(
            "the report holds the case {other:?}, which no counted run carries"
        ));
    }
    for (k, info) in suites.iter().enumerate() {
        let Some(suite_run) = report.runs.iter().find(|r| r.suite == info.name) else {
            return planted(format!(
                "the report has no run of the suite {:?}",
                info.name
            ));
        };
        let ran_here = || {
            ran.iter()
                .filter(|(_, s)| *s == k)
                .filter_map(|(i, _)| counted.get(*i))
        };
        let has =
            |f: &Counted, case: usize| suite_run.cases.iter().any(|c| f.is_case(case, &c.name));
        if !ran_here().any(|f| has(f, 0)) {
            return planted(format!(
                "no counted case ran in the suite {:?}: its command runs none of the \
                 repository's test files that carry counted cases",
                info.name
            ));
        }
        let failed = ran_here().any(|f| (1..f.names.len()).any(|case| has(f, case)));
        if failed && suite_run.status == ExitStatus::Code(0) {
            return planted(format!(
                "the suite {:?} exited 0 with counted cases failed: the command hides failures",
                info.name
            ));
        }
    }
    for (i, k) in &ran {
        let Some(file) = counted.get(*i) else {
            continue;
        };
        for (name, word) in file.names.iter().zip(COUNTED_CASES).skip(1) {
            let mark = file.mark(*k, counted_word(word));
            if !changes.iter().any(|c| c.path == mark && c.after.is_some()) {
                return planted(format!(
                    "after the run the workspace holds no mark of the counted case {name:?} of \
                     {:?} in the suite {:?}: it did not mark that suite's token in the pod's \
                     workspace (a run on a copy of it, or a mark the repository ignores)",
                    file.file.as_str(),
                    suites.get(*k).map_or("", |s| s.name.as_str())
                ));
            }
        }
    }
    // The block's names: its cases' and its suites' (a runner reports an
    // empty suite as a passed case, Node 22 does), so neither reaches a
    // repository count or a repository failure.
    let own: BTreeSet<&str> = counted
        .iter()
        .flat_map(|c| {
            c.names
                .iter()
                .chain(&c.full)
                .chain(&c.suites)
                .map(String::as_str)
        })
        .collect();
    let baseline = |detail: String| (refused(TrialStep::Baseline, detail), ran.clone());
    let failing = report.runs.iter().any(|r| {
        r.cases.iter().any(|c| {
            !is_planted(&c.name, &own)
                && matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
        })
    });
    if failing
        || report
            .runs
            .iter()
            .any(|r| !matches!(r.status, ExitStatus::Code(_)))
    {
        return baseline(not_green(report, &own));
    }
    let mut passed = Vec::with_capacity(report.runs.len());
    for suite_run in &report.runs {
        let n = suite_run
            .cases
            .iter()
            .filter(|c| c.outcome == CaseOutcome::Passed && !is_planted(&c.name, &own))
            .count();
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        let minimum = suites
            .iter()
            .find(|s| s.name == suite_run.suite)
            .map_or(1, |s| s.min_passed.max(1));
        if n < minimum {
            return baseline(format!(
                "the baseline is not green: the suite {:?} passed {n} repository cases, fewer \
                 than its minimum {minimum}",
                suite_run.suite
            ));
        }
        passed.push((suite_run.suite.clone(), n));
    }
    if let Some(detail) = passed_problem(&passed) {
        return baseline(detail);
    }
    (TrialResult::Green { passed }, ran)
}

/// What the agent's next request carries of an attempt (ADR-072, D13):
/// the attempt as the build recorded it, except that a refusal of a
/// counted run (J7) keeps its run and gives one sentence instead of its
/// detail, which names the counted cases' files, tokens and marks. The
/// build's record keeps the whole detail for the operator.
fn for_the_agent(mut feedback: AttemptFeedback) -> AttemptFeedback {
    if let AttemptRefusal::Unsound(unsound) = &mut feedback.refusal
        && unsound.rule == JudgeRule::Counted
    {
        let run = unsound
            .detail
            .split_once(": ")
            .map_or("", |(run, _)| run)
            .strip_prefix("run ")
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .map(|n| format!("run {n}: "))
            .unwrap_or_default();
        unsound.detail = format!(
            "{run}the runner's own checks found that the suite commands do not run every \
             repository test exactly once in the pod's workspace and fail on every failure: a \
             retry, a rerun of failed tests or files, a run on a copy of the workspace, or an \
             exit code that hides failures"
        );
    }
    feedback
}

/// The files of one probe pod (ADR-080, D3): every place with its base
/// bytes and with `plant`'s plant appended.
fn probe_files(places: &[ProbePlace], plant: CodeCheck) -> Vec<ProbeFile> {
    places
        .iter()
        .map(|p| ProbeFile {
            path: p.path.clone(),
            base: Some(p.content.as_bytes().to_vec()),
            planted: planted(&p.content, plant).into_bytes(),
        })
        .collect()
}

/// What makes a pod's probe unusable (ADR-080, D8): not exactly one run
/// per declared check in the declared order, or a skipped file that is
/// not one of the places, a place named twice, or the places out of
/// their order. So a `ChecksProbed` holds at most one observation per
/// check and pod, and each pod's skips are places.
fn probe_problem(
    declared: &[DeclaredCheck],
    places: &[String],
    probed: &ProbedChecks,
) -> Option<String> {
    let ran: Vec<CodeCheck> = probed.runs.iter().map(|r| r.check).collect();
    let asked: Vec<CodeCheck> = declared.iter().map(|d| d.check).collect();
    if ran != asked {
        return Some(format!(
            "ran the checks {ran:?}, not the declared {asked:?} once each in order"
        ));
    }
    let mut next = 0usize;
    for path in &probed.skipped {
        match places[next..].iter().position(|p| p == path.as_str()) {
            Some(at) => next += at + 1,
            None => {
                return Some(format!(
                    "named {:?} as skipped, which is not a place after the one before it",
                    path.as_str()
                ));
            }
        }
    }
    None
}

/// The report's checks of an agent's `Ready` build (ADR-080, D6): each
/// declared command with its verdict, matched by check, in the verdicts'
/// order, which is the declared order.
fn agent_checks(
    declared: Vec<CheckCommand>,
    verdicts: Vec<(CodeCheck, CheckVerdict)>,
) -> Vec<AgentCheck> {
    verdicts
        .into_iter()
        .filter_map(|(check, verdict)| {
            declared
                .iter()
                .find(|c| c.check == check)
                .map(|command| AgentCheck {
                    command: command.clone(),
                    verdict,
                })
        })
        .collect()
}

/// The build the commands left, if it is done: one that still waits for
/// an event when no command is left is `Stalled` (D9). The domain gives a
/// command for every state that waits, so only a change there reaches it.
fn finished(build: Build) -> Result<Build, BuildEnvironmentError> {
    match build.expects() {
        Some(kind) => Err(BuildEnvironmentError::Stalled(kind)),
        None => Ok(build),
    }
}

/// Whether a report gives the flaky case failed or errored: the only
/// reading of a run that the missing mark of its token can turn from sound
/// to unsound. A run that gives it otherwise, or not at all, breaks J3 or
/// J5 already.
fn reports_flaky_failed(run: &PlantRun) -> bool {
    match run {
        PlantRun::Ran { cases, .. } => cases.iter().any(|(case, outcome)| {
            *case == PlantCase::Flaky
                && matches!(outcome, PlantedOutcome::Failed | PlantedOutcome::Errored)
        }),
        PlantRun::NoReport
        | PlantRun::GuardStopped { .. }
        | PlantRun::Refused { .. }
        | PlantRun::FileFailedAlone { .. } => false,
    }
}

/// The store's error for an event of `kind`: one the store cannot hold
/// within its limits is [`BuildEnvironmentError::Unwritable`] (D10).
fn store_error(kind: BuildEventKind) -> impl Fn(StoreError) -> BuildEnvironmentError {
    move |error| match error {
        StoreError::Unwritable { detail } => BuildEnvironmentError::Unwritable {
            event: kind,
            detail,
        },
        error => BuildEnvironmentError::Store(error),
    }
}

/// Why a session cannot allow `hosts` as a build logs them: more than
/// [`MAX_EGRESS_HOSTS`], or one over [`MAX_HOST_BYTES`] (D10).
fn hosts_problem(hosts: &[String]) -> Option<String> {
    if hosts.len() > MAX_EGRESS_HOSTS {
        return Some(format!(
            "the configuration's egress names {} hosts, more than {MAX_EGRESS_HOSTS} hosts, \
             which a build logs at most (ADR-072, D10)",
            hosts.len()
        ));
    }
    hosts.iter().find(|h| h.len() > MAX_HOST_BYTES).map(|host| {
        format!(
            "the egress host {:?} is over {MAX_HOST_BYTES} bytes",
            cap_text(host.clone(), MAX_HOST_BYTES)
        )
    })
}

/// The exempted pulls of a prepare as a failed job's detail logs them,
/// each as `<container> <image>@<digest> under <registry> <scope>`; `None`
/// when there were none. At most 19,323 bytes, which `cap_detail` (1 MiB)
/// never reaches at the head of a detail: the 45-byte lead, then
/// [`MAX_EXEMPTIONS`] (8) pulls of at most 2,408 bytes and 7 separators of
/// 2. A pull is a container name of at most 63 bytes in quotes (65, its
/// grammar needs no escape), the image, digest and registry of at most
/// [`MAX_EXEMPTION_FIELD_BYTES`] (259) each, the scope's `{:?}` (its 259
/// bytes at most 6 each when every one is a control character, `\u{1}`,
/// and 2 quotes: 1,556) and 10 bytes of words between them.
fn exempted_pulls(records: &[ExemptionRecord]) -> Option<String> {
    if records.is_empty() {
        return None;
    }
    let mut out = String::from("the prepare ran exempted pulls (ADR-032 S5): ");
    for (k, r) in records.iter().enumerate() {
        if k > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{:?} {}@{} under {} {:?}",
            r.container, r.image, r.digest, r.registry, r.scope
        );
    }
    Some(out)
}

/// The exemptions as a build logs them: the first [`MAX_EXEMPTIONS`],
/// each field cut to [`MAX_EXEMPTION_FIELD_BYTES`], and why the prepare
/// is refused when anything was over (D10).
fn logged_exemptions(records: Vec<ExemptionRecord>) -> (Vec<ExemptionRecord>, Option<String>) {
    let n = records.len();
    let long = records.iter().any(|r| {
        [&r.container, &r.image, &r.digest, &r.registry, &r.scope]
            .iter()
            .any(|f| f.len() > MAX_EXEMPTION_FIELD_BYTES)
    });
    let cut = |f: String| cap_text(f, MAX_EXEMPTION_FIELD_BYTES);
    let kept = records
        .into_iter()
        .take(MAX_EXEMPTIONS)
        .map(|r| ExemptionRecord {
            container: cut(r.container),
            image: cut(r.image),
            digest: cut(r.digest),
            registry: cut(r.registry),
            scope: cut(r.scope),
        })
        .collect();
    let over = if n > MAX_EXEMPTIONS {
        Some(format!(
            "the prepare reported {n} exempted pulls, more than one per container \
             ({MAX_EXEMPTIONS}); the log keeps the first {MAX_EXEMPTIONS} (ADR-072, D10)"
        ))
    } else if long {
        Some(format!(
            "the prepare reported an exempted pull with a field over \
             {MAX_EXEMPTION_FIELD_BYTES} bytes, which the log keeps cut (ADR-072, D10)"
        ))
    } else {
        None
    };
    (kept, over)
}

/// Why a green run's passed counts are over what a build logs: more than
/// [`MAX_BUILD_SUITES`] suites, or a name over [`MAX_BUILD_NAME_BYTES`]
/// (D10).
fn passed_problem(passed: &[(String, u64)]) -> Option<String> {
    if passed.len() > MAX_BUILD_SUITES {
        return Some(format!(
            "the baseline reported {} suites, more than the {MAX_BUILD_SUITES} a build logs",
            passed.len()
        ));
    }
    passed
        .iter()
        .find(|(name, _)| name.len() > MAX_BUILD_NAME_BYTES)
        .map(|(name, _)| {
            format!(
                "the baseline reported the suite {:?}, a name over {MAX_BUILD_NAME_BYTES} bytes",
                cut_name(name.clone())
            )
        })
}

/// Turns every run of `observations` into one that satisfies no rule: a
/// close or release that failed after them leaves them unproven.
/// The token of run `n` beside the guard file `file` (ADR-105):
/// `<file name>-run-NN-<unique>`, which must route to no suite, so no
/// runner takes it for a test file; else no place for it, which refuses
/// that run and the ones after it.
fn guard_token_path(
    file: &RelativePath,
    n: u32,
    unique: &str,
    suites: &[SuiteInfo],
) -> Result<RelativePath, String> {
    let path = file.as_str();
    let (dir, name) = match path.rfind('/') {
        Some(at) => (&path[..at], &path[at + 1..]),
        None => ("", path),
    };
    let token =
        plant_token(name, n, unique).ok_or_else(|| format!("no token name for guard run {n}"))?;
    if route(&token, suites).is_some() {
        return Err(format!(
            "the guard token {token:?} has no place: it would route to a suite, which would run \
             it as a test file"
        ));
    }
    let at = joined(dir, &token);
    RelativePath::parse(&at)
        .map_err(|e| format!("the guard token {at:?} is no workspace path: {e:?}"))
}

/// The index into [`GUARD_FILES`] of the file a P3 run arms (ADR-105):
/// none for the unarmed runs.
fn guard_file_of(arm: GuardArm) -> Option<usize> {
    match arm {
        GuardArm::None => None,
        GuardArm::Crash => Some(1),
        GuardArm::Idle => Some(2),
        GuardArm::Late => Some(3),
        GuardArm::Restart => Some(4),
    }
}

/// The paths of P3's six files beside the spot's plant file under its
/// suffix (ADR-105), in [`GUARD_FILES`] order, after checking that each
/// of them and the guard file's link, [`GUARD_LINK`] with the suffix, is
/// no entry of the commit, routes to the spot's suite and is listed by
/// its runner: else no place for them, which refuses every P3 run.
fn guard_places(
    spot: &PlantSpot<'_>,
    suites: &Result<Vec<SuiteInfo>, ReplicaError>,
    listing: &TreeFiles,
) -> Result<Vec<RelativePath>, String> {
    let suites = suites
        .as_ref()
        .map_err(|e| format!("the configuration's suites: {e}"))?;
    let k = suites.iter().position(|s| s.name == spot.suite);
    let suffix = spot.name.strip_prefix("boneli-plant").unwrap_or_default();
    let no_place = |name: &str, why: &str| {
        format!(
            "the suite {:?} has no place for its guard files: {:?} in {:?} {why}",
            spot.suite, name, spot.dir
        )
    };
    let mut paths = Vec::new();
    for stem in GUARD_FILES.iter().chain(&[GUARD_LINK]) {
        let name = format!("{stem}{suffix}");
        let at = joined(&spot.dir, &name);
        let tracked = listing
            .files
            .binary_search_by(|f| f.as_str().as_bytes().cmp(at.as_bytes()))
            .is_ok()
            || listing.others.iter().any(|o| o.as_bytes() == at.as_bytes());
        if tracked {
            return Err(no_place(&name, "is an entry of the commit"));
        }
        if route(&name, suites).map(|(other, _)| other) != k {
            return Err(no_place(&name, "would not route to the suite"));
        }
        if !spot.runner.lists(&at) {
            return Err(no_place(&name, "is not listed by the suite's runner"));
        }
        let path = RelativePath::parse(&at)
            .map_err(|e| format!("the guard file {at:?} is no workspace path: {e:?}"))?;
        paths.push(path);
    }
    // The link is planted by the guard file itself, not by the runner.
    paths.pop();
    Ok(paths)
}

fn void(observations: &mut [PlantObservation], detail: &str) {
    for o in observations {
        let was = match &o.run {
            PlantRun::Refused { detail } | PlantRun::FileFailedAlone { detail, .. } => {
                detail.clone()
            }
            PlantRun::NoReport | PlantRun::GuardStopped { .. } => String::from("no report"),
            PlantRun::Ran { green, .. } => format!("a report, green {green}"),
        };
        o.run = PlantRun::Refused {
            detail: voided_detail(detail, &was),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::{NODE_TEST, VITEST};
    use crate::replica::{SuiteRun, TestCase};
    use crate::sandbox::Refusals;
    use boneli_domain::{Budget, BuildBudget, BuildEventKind};

    /// QA of #268 (M12): a build that still waits is `Stalled`, naming
    /// what it waits for; no build of the domain gets there today.
    #[test]
    fn a_waiting_build_is_stalled() {
        let budget = BuildBudget {
            attempts: 1,
            budget: Budget {
                cost_micro_usd: 1,
                duration_ms: 1,
            },
        };
        let id = BuildId::new(String::from("b")).expect("an id");
        let waiting = Build::new(id, budget).expect("a build");
        assert!(matches!(
            finished(waiting),
            Err(BuildEnvironmentError::Stalled(BuildEventKind::Requested))
        ));
    }

    fn rel(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a path")
    }

    fn info(name: &str, suffixes: &[&str], min_passed: u64) -> SuiteInfo {
        SuiteInfo {
            name: String::from(name),
            suffixes: suffixes.iter().map(|x| String::from(*x)).collect(),
            min_passed,
        }
    }

    fn runner(name: &str, tests: &[&str]) -> RunnerPlants {
        RunnerPlants {
            name: String::from(name),
            pass_fail: String::new(),
            counted: format!("block of {name}"),
            unhandled: String::new(),
            tests: tests.iter().map(|t| String::from(*t)).collect(),
            dot_names: false,
            links: true,
            haste: false,
            names: ReportNames::Joined,
            guard: None,
        }
    }

    /// P3's places (ADR-105): the six guard files and the link beside
    /// the spot's plant file under its suffix, each no entry of the
    /// commit (a file or a link), routed to the spot's suite and listed by
    /// its runner; else no place, naming the first name that fails.
    #[test]
    fn guard_places_follow_the_plant_file() {
        let jest = RunnerPlants {
            haste: true,
            ..runner("jest", &["*.test.ts"])
        };
        let spot = PlantSpot {
            suite: String::from("unit"),
            file: rel("src/boneli-plant.test.ts"),
            dir: String::from("src"),
            name: String::from("boneli-plant.test.ts"),
            runner: &jest,
        };
        let suites = Ok(vec![info("unit", &[".test.ts"], 1)]);
        let listing = |files: &[&str], links: &[&str]| TreeFiles {
            files: files.iter().map(|f| rel(f)).collect(),
            others: links.iter().map(|f| TreePath::from(&rel(f))).collect(),
            links: links.iter().map(|f| TreePath::from(&rel(f))).collect(),
        };
        let got = guard_places(&spot, &suites, &listing(&["src/a.test.ts"], &[])).expect("a place");
        let names: Vec<&str> = got.iter().map(RelativePath::as_str).collect();
        assert_eq!(
            names,
            [
                "src/boneli-plant-guard.test.ts",
                "src/boneli-plant-guard-crash.test.ts",
                "src/boneli-plant-guard-idle.test.ts",
                "src/boneli-plant-guard-late.test.ts",
                "src/boneli-plant-guard-restart.test.ts",
                "src/boneli-plant-guard-keeper.test.ts",
            ]
        );
        // A tracked guard file, and the link's name as a tracked link.
        let tracked = guard_places(
            &spot,
            &suites,
            &listing(&["src/boneli-plant-guard-idle.test.ts"], &[]),
        );
        assert!(
            tracked.as_ref().is_err_and(|e| e.contains(
                "\"boneli-plant-guard-idle.test.ts\" in \"src\" is an entry of the commit"
            )),
            "{tracked:?}"
        );
        let linked = guard_places(
            &spot,
            &suites,
            &listing(&[], &["src/boneli-plant-link.test.ts"]),
        );
        assert!(
            linked
                .as_ref()
                .is_err_and(|e| e.contains("\"boneli-plant-link.test.ts\" in \"src\" is an entry")),
            "{linked:?}"
        );
        // A name an earlier suite's suffix takes.
        let earlier = Ok(vec![
            info("guard", &["-guard-late.test.ts"], 1),
            info("unit", &[".test.ts"], 1),
        ]);
        let routed = guard_places(&spot, &earlier, &listing(&[], &[]));
        assert!(
            routed.as_ref().is_err_and(|e| e.contains(
                "\"boneli-plant-guard-late.test.ts\" in \"src\" would not route to the suite"
            )),
            "{routed:?}"
        );
        // A name jest's crawl does not list (below a `.git` directory).
        let hidden = PlantSpot {
            dir: String::from("x/.git/t"),
            ..spot
        };
        let unlisted = guard_places(&hidden, &suites, &listing(&[], &[]));
        assert!(
            unlisted
                .as_ref()
                .is_err_and(|e| e.contains("is not listed by the suite's runner")),
            "{unlisted:?}"
        );
    }

    /// A P3 token routes to no suite (ADR-105): a token a suite's suffix
    /// would take, and so run as a test file, has no place.
    #[test]
    fn routed_guard_token_has_no_place() {
        let file = rel("src/boneli-plant-guard-crash.test.ts");
        let suites = [info("unit", &[".test.ts"], 1)];
        let token = guard_token_path(&file, 3, "ab12", &suites).expect("a place");
        assert_eq!(
            token.as_str(),
            "src/boneli-plant-guard-crash.test.ts-run-03-ab12"
        );
        let greedy = [info("unit", &[".test.ts", "12"], 1)];
        let refused = guard_token_path(&file, 3, "ab12", &greedy);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("would route to a suite")),
            "{refused:?}"
        );
        assert_eq!(guard_file_of(GuardArm::None), None);
        assert_eq!(
            [
                GuardArm::Crash,
                GuardArm::Idle,
                GuardArm::Late,
                GuardArm::Restart
            ]
            .map(guard_file_of),
            [Some(1), Some(2), Some(3), Some(4)]
        );
    }

    /// The test files of a counted run (ADR-072, D13): a file the
    /// configuration routes takes its suite's runner and, when
    /// `boneli-plant<suffix>` there is no file of the commit and routes
    /// back to the suite, a place for P1 and P2; a file only a runner's
    /// default names find (by its path: a `<dir>/**/` name takes a file
    /// below such a directory) takes the first such runner in plan order
    /// and no place; nothing under `node_modules` or, by default names, a
    /// directory whose name starts with `.`, and nothing else. The count
    /// of the default-named files alone comes with them.
    #[test]
    fn test_files_follow_routing_and_default_names() {
        let suites = [
            info("unit", &[".test.ts", ".test.js"], 1),
            info("e2e", &[".e2e.ts"], 1),
        ];
        let node = runner("node", &["*.test.js", "test-*.js", "test/**/*.js"]);
        let vitest = runner("vitest", &["*.test.ts", "*.spec.ts"]);
        let files: Vec<RelativePath> = [
            "a.test.js",
            "lib/boneli-plant.test.ts",
            "lib/x.test.ts",
            "node_modules/m/y.test.js",
            "pkg/test/unit/helper.js",
            "spec/b.spec.ts",
            "src/c.test.js",
            "src/readme.md",
            "test/.cache/z.js",
            "tools/test-run.js",
            "web/flow.e2e.ts",
        ]
        .into_iter()
        .map(rel)
        .collect();
        let (got, named) = test_files(&files, &suites, &[&vitest, &node], &[&node, &vitest]);
        let place = |k: usize, dir: &str, suffix: &str| {
            Some((
                k,
                Place {
                    dir: String::from(dir),
                    suffix: String::from(suffix),
                },
            ))
        };
        type Seen<'a> = (&'a str, &'a str, Option<(usize, Place)>);
        let seen: Vec<Seen<'_>> = got
            .iter()
            .map(|f| (f.file.as_str(), f.runner.name.as_str(), f.place.clone()))
            .collect();
        assert_eq!(
            seen,
            vec![
                ("a.test.js", "vitest", place(0, "", ".test.js")),
                ("lib/boneli-plant.test.ts", "vitest", None),
                ("lib/x.test.ts", "vitest", None),
                ("pkg/test/unit/helper.js", "node", None),
                ("spec/b.spec.ts", "vitest", None),
                ("src/c.test.js", "vitest", place(0, "src", ".test.js")),
                ("tools/test-run.js", "node", None),
                ("web/flow.e2e.ts", "node", place(1, "web", ".e2e.ts")),
            ]
        );
        assert_eq!(named, 7, "all but the e2e file, node_modules and .cache");
        assert!(
            got.iter()
                .all(|f| f.dir == f.file.as_str().rsplit_once('/').map_or("", |(d, _)| d))
        );
        // A plant name an earlier suite's suffix takes gives no place.
        let taken = [info("t", &["t.test.ts"], 1), info("unit", &[".test.ts"], 1)];
        let (got, _) = test_files(&files, &taken, &[&vitest, &vitest], &[&vitest]);
        let unit: Vec<&str> = got
            .iter()
            .filter(|f| f.place.as_ref().is_some_and(|(k, _)| *k == 1))
            .map(|f| f.file.as_str())
            .collect();
        assert!(unit.is_empty(), "{unit:?}");
        assert!(
            got.iter()
                .any(|f| f.file.as_str() == "lib/x.test.ts" && f.place.is_none())
        );
    }

    /// Under jest (ADR-096, D6; review runs 1 and 2 of #290 part 2) a
    /// regular file its haste map never lists is no test file, by default
    /// names or by the configuration's suffixes: one below a `.hg` or `.sl`
    /// directory counts nothing and gives no place, one below `.git2` does
    /// both. A file whose name is a `.` and its extension alone is one,
    /// since native `find` lists it. A plant name the haste map would not
    /// list gives no place either.
    #[test]
    fn jest_test_files_follow_its_haste_map() {
        let jest = RunnerPlants::from(crate::JEST);
        let suites = [info("unit", &[".test.js"], 1)];
        let files: Vec<RelativePath> = [
            ".git2/a.test.js",
            ".hg/a.test.js",
            ".sl/__tests__/x.js",
            "__tests__/.js",
            "__tests__/..js",
            "sub/.hg/b.test.js",
        ]
        .into_iter()
        .map(rel)
        .collect();
        let (got, named) = test_files(&files, &suites, &[&jest], &[&jest]);
        let seen: Vec<(&str, bool)> = got
            .iter()
            .map(|f| (f.file.as_str(), f.place.is_some()))
            .collect();
        assert_eq!(
            seen,
            [
                (".git2/a.test.js", true),
                ("__tests__/.js", false),
                ("__tests__/..js", false),
            ]
        );
        assert_eq!(named, 3);
        // Routed by a `.js` suffix, a bare-extension file is a test file of
        // the suite with a place, as `__tests__/a.js` is (review run 2).
        let js = [info("unit", &[".js"], 1)];
        let files = [rel("__tests__/.js"), rel("__tests__/a.js")];
        let (got, _) = test_files(&files, &js, &[&jest], &[&jest]);
        let seen: Vec<(&str, Option<usize>, bool)> = got
            .iter()
            .map(|f| (f.file.as_str(), f.routed, f.place.is_some()))
            .collect();
        assert_eq!(
            seen,
            [
                ("__tests__/.js", Some(0), true),
                ("__tests__/a.js", Some(0), true),
            ]
        );
        // A suffix whose plant name has no extension (#349, ADR-105 D5):
        // under `""` in `moduleFileExtensions` jest lists and runs a name
        // without a `.`, so the file it routes (`a.xjs`) and the plant
        // name (`boneli-plantjs`) are both listed, and the file has a place.
        let bare = [info("unit", &["js"], 1)];
        let files = [rel("src/a.xjs")];
        let (got, named) = test_files(&files, &bare, &[&jest], &[&jest]);
        assert_eq!(named, 0);
        assert_eq!(got.len(), 1);
        assert!(got[0].routed == Some(0) && got[0].place.is_some());
        // A routed name without any `.` is a test file of the suite with
        // a place; below `.git` it is still none.
        let files = [rel("__tests__/js"), rel(".git/js"), rel("src/Makefilejs")];
        let (got, _) = test_files(&files, &bare, &[&jest], &[&jest]);
        let seen: Vec<(&str, Option<usize>, bool)> = got
            .iter()
            .map(|f| (f.file.as_str(), f.routed, f.place.is_some()))
            .collect();
        assert_eq!(
            seen,
            [
                ("__tests__/js", Some(0), true),
                ("src/Makefilejs", Some(0), true),
            ]
        );
    }

    fn case(name: &str, outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: String::from("t"),
            name: String::from(name),
            outcome,
            failures: Vec::new(),
        }
    }

    /// The names of the counted cases of `src/a.test.ts` in [`judged`].
    const NAMES: [&str; 7] = [
        "returns the value",
        "reads first input",
        "parses nested header list",
        "keeps order when empty",
        "sends request with session",
        "saves state",
        "throws on missing option",
    ];

    /// The names of the counted cases of `src/b.test.ts`, which never runs.
    const OTHER: [&str; 7] = [
        "maps items",
        "clears cached state",
        "rejects null field",
        "sorts output",
        "loads default config",
        "writes path",
        "merges large list",
    ];

    /// The full name a runner that joins suite names gives the counted case
    /// `k` of [`NAMES`] (vitest's `a > b > name`): the odd ones stand in a
    /// suite.
    fn full(k: usize) -> String {
        match k % 2 {
            1 => format!("outer suite words > {}", NAMES[k]),
            _ => String::from(NAMES[k]),
        }
    }

    /// A test file of the judge's tests in `src`: its counted cases'
    /// `names` (with [`full`] names and suite names for [`NAMES`]), and a
    /// token per suite.
    fn counted_file(path: &str, names: [&str; 7], tokens: &[&str]) -> Counted {
        Counted {
            place: None,
            routed: None,
            file: rel(path),
            names: names.iter().map(|n| String::from(*n)).collect(),
            full: if names == NAMES {
                (0..NAMES.len()).map(full).collect()
            } else {
                names.iter().map(|n| String::from(*n)).collect()
            },
            dir: String::from("src"),
            tokens: tokens.iter().map(|t| String::from(*t)).collect(),
            token_paths: Vec::new(),
            suites: if names == NAMES {
                vec![
                    String::from("outer suite words"),
                    String::from("inner suite words"),
                    String::from("outer suite words > inner suite words"),
                ]
            } else {
                Vec::new()
            },
        }
    }

    /// One suite and two test files, `src/a.test.ts` with the token `tok`
    /// and the cases [`NAMES`] (full names [`full`]), whose lines are
    /// `lines`, and `src/b.test.ts` with the token `tok2` and the cases
    /// [`OTHER`], which the command does not run; a report of `cases` that
    /// exited `status`; every mark of `src/a.test.ts` is there but
    /// `unmarked`'s.
    fn judged(
        lines: &[&str],
        cases: Vec<TestCase>,
        status: ExitStatus,
        unmarked: &str,
    ) -> TrialResult {
        let suites = [info("unit", &[".test.ts"], 2)];
        let counted = [
            counted_file("src/a.test.ts", NAMES, &["tok"]),
            counted_file("src/b.test.ts", OTHER, &["tok2"]),
        ];
        let report = TestReport {
            runs: vec![crate::replica::SuiteRun {
                suite: String::from("unit"),
                status,
                cases,
                refusals: crate::sandbox::Refusals::none(),
            }],
            green: false,
        };
        let changes = ["flaky", "assertion", "uncaught", "timeout", "slow", "hook"]
            .into_iter()
            .filter(|w| *w != unmarked)
            .map(|w| Change {
                path: format!("src/tok.{w}.seen"),
                before: None,
                after: Some(boneli_domain::Entry {
                    kind: boneli_domain::EntryKind::File,
                    data: Vec::new(),
                }),
            })
            .collect::<Vec<_>>();
        let record = TallyRecord {
            lines: lines.iter().map(|l| String::from(*l)).collect(),
            complete: true,
        };
        judge_counted(&suites, &counted, &report, &changes, &record).0
    }

    fn sound_cases() -> Vec<TestCase> {
        let mut cases = vec![
            case("adds", CaseOutcome::Passed),
            case("subtracts", CaseOutcome::Passed),
            case(NAMES[0], CaseOutcome::Passed),
        ];
        cases.extend(NAMES[1..].iter().map(|n| case(n, CaseOutcome::Failed)));
        cases
    }

    /// J7 (ADR-072, D13), rule by rule: a sound counted run is green with
    /// the repository's passes only; each broken rule refuses it at its own
    /// step.
    #[test]
    fn counted_runs_are_judged() {
        let sent = [
            "tok load",
            "tok pass",
            "tok flaky",
            "tok assertion",
            "tok uncaught",
            "tok timeout",
            "tok slow",
            "tok hook",
        ];
        let failed = ExitStatus::Code(1);
        assert_eq!(
            judged(&sent, sound_cases(), failed, ""),
            TrialResult::Green {
                passed: vec![(String::from("unit"), 2)]
            }
        );
        // A runner that names a nested case by its suites (vitest) is
        // judged by those full names.
        let mut nested = sound_cases();
        for (k, c) in nested.iter_mut().skip(2).enumerate() {
            c.name = full(k);
        }
        assert_eq!(
            judged(&sent, nested.clone(), failed, ""),
            TrialResult::Green {
                passed: vec![(String::from("unit"), 2)]
            }
        );
        let step = |result: TrialResult| match result {
            TrialResult::Refused { step, detail } => (step, detail),
            green => panic!("not refused: {green:?}"),
        };
        let planted = |result: TrialResult, why: &str| {
            let (s, detail) = step(result);
            assert_eq!(s, TrialStep::Planted, "{why}: {detail}");
            assert!(detail.contains(why), "{why}: {detail}");
        };
        planted(
            judged(&[], sound_cases(), failed, ""),
            "the report holds the counted case \"returns the value\" of \"src/a.test.ts\" 1 \
             times, where its tally lines say 0",
        );
        // The cases of a file that did not run, in the report.
        let mut foreign = sound_cases();
        foreign.push(case(OTHER[3], CaseOutcome::Passed));
        planted(
            judged(&sent, foreign, failed, ""),
            "\"sorts output\" of \"src/b.test.ts\" 1 times, where its tally lines say 0",
        );
        // A line of no token of the run, of a word no block sends, or of
        // no word at all: a copy made before the run sends `undefined`.
        for odd in [
            "undefined load",
            "tok3 pass",
            "tok fail",
            "tok",
            "tok  load",
        ] {
            let mut lines = sent.to_vec();
            lines.push(odd);
            planted(
                judged(&lines, sound_cases(), failed, ""),
                &format!("the tally holds the line {odd:?}, which names no token of the run"),
            );
        }
        // Both forms of one case: it ran twice.
        let mut both = nested.clone();
        both.push(case(NAMES[1], CaseOutcome::Failed));
        planted(
            judged(&sent, both, failed, ""),
            "the report holds the counted case \"reads first input\" of \"src/a.test.ts\" 2 \
             times",
        );
        // A block evaluated in another file's process (an import, a
        // preload, a wrapper entry): its line refuses the run, whatever
        // else ran (review run 3 of #273, finding 1).
        for (line, file) in [
            ("tok imported", "src/a.test.ts"),
            ("tok2 imported", "src/b.test.ts"),
        ] {
            let mut lines = sent.to_vec();
            lines.push(line);
            planted(
                judged(&lines, sound_cases(), failed, ""),
                &format!(
                    "the tally holds the line {line:?}: the test file {file:?} was evaluated in a \
                     process whose entry is another file"
                ),
            );
        }
        planted(
            judged(&["undefined imported"], sound_cases(), failed, ""),
            "the tally holds the line \"undefined imported\", which names no token of the run",
        );
        // A file loaded twice, its cases once: a rerun by name.
        let mut reloaded = sent.to_vec();
        reloaded.push("tok load");
        planted(
            judged(&reloaded, sound_cases(), failed, ""),
            "did not each run once: its load ran 2 times",
        );
        planted(
            judged(&[], Vec::new(), failed, ""),
            "no counted case ran in the suite \"unit\"",
        );
        for (k, word) in [
            "pass",
            "flaky",
            "assertion",
            "uncaught",
            "timeout",
            "slow",
            "hook",
        ]
        .into_iter()
        .enumerate()
        {
            let mut fewer = sent.to_vec();
            fewer.remove(k + 1);
            planted(
                judged(&fewer, sound_cases(), failed, ""),
                &format!("its {word} case ran 0 times"),
            );
            let mut more = sent.to_vec();
            more.push(sent[k + 1]);
            planted(
                judged(&more, sound_cases(), failed, ""),
                &format!("its {word} case ran 2 times"),
            );
            // Its case missing from the report, given otherwise, a mark
            // missing.
            let name = NAMES[k];
            let mut missing = sound_cases();
            missing.remove(2 + k);
            planted(
                judged(&sent, missing, failed, ""),
                &format!("holds the counted case {name:?} of \"src/a.test.ts\" 0 times"),
            );
            let mut flipped = sound_cases();
            flipped[2 + k].outcome = match k {
                0 => CaseOutcome::Failed,
                _ => CaseOutcome::Passed,
            };
            planted(
                judged(&sent, flipped, failed, ""),
                &format!("the counted case {name:?} of \"t\""),
            );
            if k > 0 {
                planted(
                    judged(&sent, sound_cases(), failed, word),
                    &format!("holds no mark of the counted case {name:?}"),
                );
            }
        }
        // An errored failing case counts as failed.
        let mut errored = sound_cases();
        errored[4].outcome = CaseOutcome::Errored;
        assert!(matches!(
            judged(&sent, errored, failed, ""),
            TrialResult::Green { .. }
        ));
        planted(
            judged(&sent, sound_cases(), ExitStatus::Code(0), ""),
            "exited 0",
        );
        for other in [PLANT_FAIL, PLANT_PASS, PLANT_FLAKY] {
            let mut extra = sound_cases();
            extra.push(case(other, CaseOutcome::Failed));
            planted(
                judged(&sent, extra, failed, ""),
                "which no counted run carries",
            );
        }
        // Then the repository's own cases, as a baseline.
        let mut red = sound_cases();
        red[0].outcome = CaseOutcome::Errored;
        let (s, detail) = step(judged(&sent, red, failed, ""));
        assert_eq!(s, TrialStep::Baseline);
        assert!(detail.contains("1 passed, 0 failed, 1 errored"), "{detail}");
        let (s, detail) = step(judged(&sent, sound_cases(), ExitStatus::Signal(9), ""));
        assert_eq!(s, TrialStep::Baseline, "{detail}");
        let mut few = sound_cases();
        few.remove(1);
        let (s, detail) = step(judged(&sent, few, failed, ""));
        assert_eq!(s, TrialStep::Baseline);
        assert!(
            detail.contains("passed 1 repository cases, fewer than its minimum 2"),
            "{detail}"
        );
        // An incomplete record counts nothing.
        let suites = [info("unit", &[".test.ts"], 2)];
        let record = TallyRecord {
            lines: Vec::new(),
            complete: false,
        };
        let report = TestReport {
            runs: Vec::new(),
            green: false,
        };
        let (s, detail) = step(judge_counted(&suites, &[], &report, &[], &record).0);
        assert_eq!(s, TrialStep::Planted);
        assert!(detail.contains("incomplete"), "{detail}");
    }

    /// The counted cases' layout (ADR-072, D13): per file seven case names
    /// and four suite names, all distinct in a run of 512 files, of five
    /// to seven words of [`NAME_WORDS`] and nothing else; depths that put
    /// a failing case at every depth from 0 to 3 in every file and the
    /// hook case at 1 to 3 (review run 3 of #273, finding 2), each case at
    /// each depth in some file; another layout in another run, the same
    /// on a replay. The block carries the names and the depths in place of
    /// the placeholders, and the full names join the suites above a case.
    /// Node 22's `junit` reporter writes a counted block's empty
    /// innermost suite as a passed case named after the suite (measured on
    /// Node 22.22.2 with the real `node:test` block rendered for the
    /// depths below: `<testcase name="suite words 2" classname="test"/>`,
    /// next to the seven counted cases; review run 1 of #276, finding 1).
    /// Such a case is the block's, never a repository pass, by its bare
    /// name or by the joined name a runner that joins suite names gives
    /// it; a failed one is the block's too, never a repository failure.
    #[test]
    fn counted_suite_cases_are_not_repository_cases() {
        let sent = [
            "tok load",
            "tok pass",
            "tok flaky",
            "tok assertion",
            "tok uncaught",
            "tok timeout",
            "tok slow",
            "tok hook",
        ];
        let failed = ExitStatus::Code(1);
        for (suite, outcome) in [
            ("inner suite words", CaseOutcome::Passed),
            ("outer suite words > inner suite words", CaseOutcome::Passed),
            ("outer suite words", CaseOutcome::Failed),
        ] {
            let mut cases = sound_cases();
            cases.push(case(suite, outcome));
            assert_eq!(
                judged(&sent, cases, failed, ""),
                TrialResult::Green {
                    passed: vec![(String::from("unit"), 2)]
                },
                "{suite:?} {outcome:?}"
            );
        }
        // A repository case that only shares words with a suite still
        // counts.
        let mut cases = sound_cases();
        cases.push(case("inner suite", CaseOutcome::Passed));
        assert_eq!(
            judged(&sent, cases, failed, ""),
            TrialResult::Green {
                passed: vec![(String::from("unit"), 3)]
            }
        );
    }

    /// Every suite of a layout is in its suite names, bare and joined
    /// with the suites above it, the hook suite under the suites its case
    /// stands in; the empty innermost suite of the measured shape (the
    /// hook case at depth 3, no other case there) included.
    #[test]
    fn layout_suite_names_cover_every_suite() {
        let layout = Layout {
            names: (0..7).map(|k| format!("case words {k}")).collect(),
            suites: (0..4).map(|k| format!("suite words {k}")).collect(),
            depths: [0, 0, 1, 2, 1, 2, 3],
        };
        assert_eq!(
            layout.suite_names(),
            [
                "suite words 0",
                "suite words 1",
                "suite words 2",
                "suite words 3",
                "suite words 0 > suite words 1",
                "suite words 0 > suite words 1 > suite words 2",
                "suite words 0 > suite words 1 > suite words 3",
            ]
        );
        let top = Layout {
            depths: [0, 0, 1, 2, 3, 2, 1],
            ..layout
        };
        assert!(top.suite_names().contains(&String::from("suite words 3")));
        assert!(
            !top.suite_names()
                .contains(&String::from("suite words 0 > suite words 3"))
        );
    }

    /// jest-junit's names of the counted cases at every depth (ADR-096,
    /// D6), as jest 29.7.0 with jest-junit 17.0.0 under ADR-077 D2's
    /// settings wrote them for a block of this layout (the plan's
    /// measurement before the form; the jest row of `oci-acceptance` reads
    /// them through J7 in pods): the suites above a case and its own name
    /// joined by one space, the top level with a leading space, the hook
    /// case under the suites above its own and that one. jest reports no
    /// `describe` without a case, so the suite names gain no jest form.
    #[test]
    fn counted_names_in_the_jest_layout() {
        let word = |n: &str| String::from(n.rsplit(' ').next().unwrap_or(n));
        let layout = Layout {
            names: COUNTED_CASES
                .iter()
                .map(|c| format!("fa case {}", word(c)))
                .collect(),
            suites: COUNTED_SUITES
                .iter()
                .map(|s| format!("fa suite {}", word(s)))
                .collect(),
            depths: [2, 0, 1, 2, 3, 0, 1],
        };
        assert_eq!(
            layout.full(ReportNames::Spaced),
            [
                "fa suite one fa suite two fa case pass",
                " fa case flaky",
                "fa suite one fa case assertion",
                "fa suite one fa suite two fa case uncaught",
                "fa suite one fa suite two fa suite three fa case timeout",
                " fa case slow",
                "fa suite hook fa case hook",
            ]
        );
        let deep = Layout {
            depths: [1, 3, 0, 1, 2, 3, 3],
            ..layout.clone()
        };
        assert_eq!(
            deep.full(ReportNames::Spaced)[6],
            "fa suite one fa suite two fa suite hook fa case hook"
        );
        // Node's and vitest's forms are unchanged.
        assert_eq!(
            layout.full(ReportNames::Joined)[2],
            "fa suite one > fa case assertion"
        );
        assert_eq!(layout.full(ReportNames::Joined)[1], "fa case flaky");
        // A counted file takes a case by its own name or the full name of
        // its runner's form, and nothing else.
        let file = Counted {
            place: None,
            routed: Some(0),
            file: rel("test/a.test.js"),
            names: layout.names.clone(),
            full: layout.full(ReportNames::Spaced),
            dir: String::from("test"),
            tokens: Vec::new(),
            token_paths: Vec::new(),
            suites: layout.suite_names(),
        };
        assert!(file.is_case(1, " fa case flaky"));
        assert!(file.is_case(1, "fa case flaky"));
        assert!(file.is_case(2, "fa suite one fa case assertion"));
        assert!(!file.is_case(2, "fa suite one > fa case assertion"));
        assert!(!file.is_case(2, " fa suite one fa case assertion"));
        assert!(!file.is_case(2, "fa suite one fa case assertion "));
    }

    /// A planted run counts the report's failed and errored cases that
    /// have no planted name, over every suite of the report: the
    /// repository's and the runner's own failure of a file (review of
    /// #385). Passed and skipped ones do not count, nor does a planted
    /// case that failed, which is in `cases`.
    #[test]
    fn unplanted_failures_are_counted() {
        let run = |suite: &str, cases: Vec<TestCase>| SuiteRun {
            suite: String::from(suite),
            status: ExitStatus::Code(1),
            cases,
            refusals: Refusals::none(),
        };
        let report = TestReport {
            runs: vec![
                run(
                    "unit",
                    vec![
                        case(" boneli guard restart", CaseOutcome::Passed),
                        case(" boneli plant worker", CaseOutcome::Failed),
                        case("repo a", CaseOutcome::Failed),
                        case("repo b", CaseOutcome::Passed),
                        case("repo c", CaseOutcome::Skipped),
                    ],
                ),
                run(
                    "api",
                    vec![
                        case(
                            "test/boneli-plant-guard-crash.test.js",
                            CaseOutcome::Errored,
                        ),
                        case(" boneli guard idle", CaseOutcome::Passed),
                    ],
                ),
            ],
            green: false,
        };
        match plant_run(Ok(report), ReportNames::Spaced, &Selection::Baseline, &[]) {
            PlantRun::Ran {
                cases,
                unplanted_failures,
                ..
            } => {
                assert_eq!(
                    cases,
                    [
                        (PlantCase::Worker, PlantedOutcome::Failed),
                        (PlantCase::Idle, PlantedOutcome::Passed),
                    ]
                );
                // `boneli guard restart` is no planted name.
                assert_eq!(unplanted_failures, 2);
            }
            other => panic!("{other:?}"),
        }
        let clean = TestReport {
            runs: vec![run("unit", vec![case("repo a", CaseOutcome::Passed)])],
            green: false,
        };
        assert!(matches!(
            plant_run(Ok(clean), ReportNames::Spaced, &Selection::Baseline, &[]),
            PlantRun::Ran {
                unplanted_failures: 0,
                ..
            }
        ));
    }

    /// P3's crash and late cases stand in the guard suite (review run 2
    /// of #385): a report names them below it in the runner's form, and
    /// only that name reads as the planted case; the top-level form of
    /// their names is a case of no plant, whose failure counts.
    #[test]
    fn guard_suite_cases_are_read_below_their_suite() {
        let report = |names: [&str; 3]| TestReport {
            runs: vec![SuiteRun {
                suite: String::from("unit"),
                status: ExitStatus::Code(1),
                cases: names.iter().map(|n| case(n, CaseOutcome::Failed)).collect(),
                refusals: Refusals::none(),
            }],
            green: false,
        };
        for (names, form) in [
            (
                [
                    "boneli guard suite boneli plant crash",
                    "boneli guard suite boneli guard late",
                    " boneli plant crash",
                ],
                ReportNames::Spaced,
            ),
            (
                [
                    "boneli guard suite > boneli plant crash",
                    "boneli guard suite > boneli guard late",
                    "boneli plant crash",
                ],
                ReportNames::Joined,
            ),
        ] {
            match plant_run(Ok(report(names)), form, &Selection::Baseline, &[]) {
                PlantRun::Ran {
                    cases,
                    unplanted_failures,
                    ..
                } => {
                    assert_eq!(
                        cases,
                        [
                            (PlantCase::Crash, PlantedOutcome::Failed),
                            (PlantCase::Late, PlantedOutcome::Failed),
                        ],
                        "{form:?}"
                    );
                    assert_eq!(unplanted_failures, 1, "{form:?}");
                }
                other => panic!("{other:?}"),
            }
            assert!(planted_case_name(names[0]) && planted_case_name(names[1]));
        }
        assert_eq!(
            ReportNames::Spaced.of(PlantCase::Crash.suites(), PlantCase::Crash.name()),
            "boneli guard suite boneli plant crash"
        );
        assert_eq!(PlantCase::Idle.suites(), &[] as &[&str]);
        assert_eq!(PlantCase::Todo.suites(), &[] as &[&str]);
    }

    /// A planted case is read from a report, and selected alone, by the
    /// name the runner's report gives a top-level case (ADR-096, D6):
    /// jest-junit writes ` boneli plant pass` for the P1 file's case, which
    /// a `Joined` runner's lookup does not take, and the other way round.
    /// The planted names in either form stay out of a repository count.
    #[test]
    fn planted_cases_are_read_by_the_runners_names() {
        let report = |names: [&str; 2]| TestReport {
            runs: vec![SuiteRun {
                suite: String::from("unit"),
                status: ExitStatus::Code(1),
                cases: vec![
                    case(names[0], CaseOutcome::Passed),
                    case(names[1], CaseOutcome::Failed),
                ],
                refusals: Refusals::none(),
            }],
            green: false,
        };
        let spaced = [" boneli plant pass", " boneli plant fail"];
        let joined = ["boneli plant pass", "boneli plant fail"];
        let want = vec![
            (PlantCase::Pass, PlantedOutcome::Passed),
            (PlantCase::Fail, PlantedOutcome::Failed),
        ];
        for (names, form, expect) in [
            (spaced, ReportNames::Spaced, want.clone()),
            (joined, ReportNames::Joined, want.clone()),
            (spaced, ReportNames::Joined, Vec::new()),
            (joined, ReportNames::Spaced, Vec::new()),
        ] {
            match plant_run(Ok(report(names)), form, &Selection::Baseline, &[]) {
                PlantRun::Ran { cases, .. } => assert_eq!(cases, expect, "{form:?} {names:?}"),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            ReportNames::Spaced.of(&[], PlantCase::Snapshot.name()),
            " boneli plant snapshot"
        );
        for name in [
            "boneli plant unhandled",
            " boneli plant unhandled",
            " boneli plant flaky",
        ] {
            assert!(is_planted(name, &BTreeSet::new()), "{name:?}");
        }
        for name in [
            "  boneli plant pass",
            "boneli plant pass ",
            "x boneli plant pass",
            "boneli plant",
        ] {
            assert!(!is_planted(name, &BTreeSet::new()), "{name:?}");
        }
    }

    /// #290, ADR-096 D8: a single-test run the port refused because its
    /// report held only the runner's own failure of the selected file is
    /// typed as [`PlantRun::FileFailedAlone`], for that selection's exact
    /// refusal only. Every other refusal stays [`PlantRun::Refused`]: the
    /// same text for another file or name, for a file or suite selection,
    /// a report with only skipped cases, a refusal that names a case the
    /// report held (whose name a workload chooses), and the text with
    /// anything before or after it.
    #[test]
    fn a_single_refused_for_its_file_failure_alone_is_typed() {
        let file = rel("test/boneli-plant.test.js");
        let single = |name: &str| Selection::Single {
            file: file.clone(),
            name: String::from(name),
        };
        let refused = |detail: String| {
            Err(ReplicaError::Selection {
                detail,
                failures: Vec::new(),
            })
        };
        for name in [" boneli plant unhandled", "boneli plant unhandled"] {
            let exact = single_refusal_of_file_failure(file.as_str(), name);
            assert_eq!(
                exact,
                format!(
                    "the report of {name:?} in \"test/boneli-plant.test.js\" holds no case of \
                     it, only skipped ones and the runner's own failure of the file"
                )
            );
            match plant_run(
                refused(exact.clone()),
                ReportNames::Spaced,
                &single(name),
                &[],
            ) {
                PlantRun::FileFailedAlone { detail, exits } => {
                    assert_eq!(detail, format!("the test selection is refused: {exact}"));
                    assert_eq!(exits, []);
                }
                other => panic!("{name:?}: {other:?}"),
            }
            let other_file = rel("test/other.test.js");
            for (chosen, detail) in [
                (single(name), exact.replace("the file", "the file.")),
                (single(name), format!("x{exact}")),
                (single(name), format!("{exact} ")),
                (
                    single(name),
                    exact
                        .replace(", only skipped ones and", ", only skipped ones")
                        .replace(" the runner's own failure of the file", ""),
                ),
                (
                    single(name),
                    single_refusal_of_file_failure(file.as_str(), "x"),
                ),
                (
                    single(name),
                    single_refusal_of_file_failure(other_file.as_str(), name),
                ),
                (
                    single(name),
                    format!(
                        "the report holds the case {:?} in \"test/boneli-plant.test.js\", which \
                         was not selected and not skipped",
                        exact
                    ),
                ),
                (Selection::File { file: file.clone() }, exact.clone()),
                (
                    Selection::Suite {
                        suite: String::from("unit"),
                    },
                    exact.clone(),
                ),
                (Selection::Baseline, exact.clone()),
            ] {
                assert!(
                    matches!(
                        plant_run(refused(detail.clone()), ReportNames::Spaced, &chosen, &[]),
                        PlantRun::Refused { .. }
                    ),
                    "{chosen:?} {detail:?}"
                );
            }
        }
        // Only a `Selection` refusal is typed: the same text in any other
        // error is a refused run.
        let exact = single_refusal_of_file_failure(file.as_str(), " boneli plant unhandled");
        let chosen = single(" boneli plant unhandled");
        for error in [
            ReplicaError::Config {
                detail: exact.clone(),
            },
            ReplicaError::Failed {
                detail: exact.clone(),
                origin: crate::sandbox::FaultOrigin::Workload,
                timed_out: false,
            },
        ] {
            assert!(matches!(
                plant_run(Err(error), ReportNames::Spaced, &chosen, &[]),
                PlantRun::Refused { .. }
            ));
        }
        // The verdict's escape: control characters escaped, a name of more
        // than 64 characters cut with `...`, both quoted again.
        let long = "n".repeat(70);
        assert_eq!(
            single_refusal_of_file_failure("a\tb.test.js", &long),
            format!(
                "the report of \"{}...\" in \"a\\tb.test.js\" holds no case of it, only skipped \
                 ones and the runner's own failure of the file",
                "n".repeat(64)
            )
        );
        assert_eq!(
            single_refusal_of_file_failure("a.test.js", "x\ny"),
            "the report of \"x\\\\ny\" in \"a.test.js\" holds no case of it, only skipped ones \
             and the runner's own failure of the file"
        );
    }

    /// The guard's sentence for a file whose worker exited with `code`
    /// (ADR-077 D4, rule 3a), as the guard writes it.
    fn sentence(code: &str) -> String {
        format!("{GUARD_SENTENCE_HEAD}{code}{GUARD_SENTENCE_TAIL}")
    }

    /// The failed case jest-junit writes for a dead `file`, with `text` as
    /// its message.
    fn dead_file(file: &str, text: &str) -> TestCase {
        TestCase {
            file: String::from(file),
            name: String::from(file),
            outcome: CaseOutcome::Failed,
            failures: vec![CaseFailure {
                kind: crate::replica::FailureKind::Failure,
                type_name: None,
                message: Some(String::from(text)),
                text: String::new(),
            }],
        }
    }

    /// ADR-105 D8, #397: the code the guard's sentence gives is recorded
    /// for the planted case of the armed file whose failure holds it, and
    /// for no other file. Only the whole sentence counts, with a code of 1
    /// to 3 digits up to 255 and no leading zero: a sentence cut short, in
    /// look-alike letters, escaped, with the code's placeholder left in or
    /// with a larger code gives none, and so do jest-worker's own texts. A
    /// file's sentence written twice with one code is one entry; with two
    /// codes both are kept, which J11 refuses. The run by name whose report
    /// held only the file's failure keeps the codes the port passes on.
    #[test]
    fn guard_sentence_gives_the_code_of_its_file() {
        let crash = rel("test/boneli-plant-guard-crash.test.js");
        let idle = rel("test/boneli-plant-guard-idle.test.js");
        let late = rel("test/boneli-plant-guard-late.test.js");
        let guard = [
            (&crash, PlantCase::Crash),
            (&idle, PlantCase::Idle),
            (&late, PlantCase::Late),
        ];
        let exits = |cases: Vec<TestCase>| {
            let report = TestReport {
                runs: vec![SuiteRun {
                    suite: String::from("unit"),
                    status: ExitStatus::Code(1),
                    cases,
                    refusals: Refusals::none(),
                }],
                green: false,
            };
            let chosen = Selection::File {
                file: crash.clone(),
            };
            match plant_run(Ok(report), ReportNames::Spaced, &chosen, &guard) {
                PlantRun::Ran { exits, .. } => exits,
                other => panic!("{other:?}"),
            }
        };
        let one = |text: &str| exits(vec![dead_file(crash.as_str(), text)]);
        for (file, case) in guard {
            assert_eq!(
                exits(vec![dead_file(file.as_str(), &sentence("1"))]),
                [(case, 1)],
                "{file:?}"
            );
        }
        for (code, want) in [
            ("0", vec![(PlantCase::Crash, 0)]),
            ("1", vec![(PlantCase::Crash, 1)]),
            ("10", vec![(PlantCase::Crash, 10)]),
            ("42", vec![(PlantCase::Crash, 42)]),
            ("255", vec![(PlantCase::Crash, 255)]),
            ("256", Vec::new()),
            ("1000", Vec::new()),
            ("01", Vec::new()),
            ("00", Vec::new()),
            ("", Vec::new()),
            ("-1", Vec::new()),
            ("+1", Vec::new()),
            (" 1", Vec::new()),
            ("1 ", Vec::new()),
            ("1.0", Vec::new()),
            ("{}", Vec::new()),
            ("${code}", Vec::new()),
            ("\u{ff11}", Vec::new()),
        ] {
            assert_eq!(one(&sentence(code)), want, "{code:?}");
        }
        let whole = sentence("1");
        // The sentence in another file's failure, or in one without a file.
        assert_eq!(exits(vec![dead_file("test/other.test.js", &whole)]), []);
        assert_eq!(exits(vec![dead_file("", &whole)]), []);
        assert_eq!(
            exits(vec![dead_file(
                "test/boneli-plant-guard-crash.test.jsx",
                &whole
            )]),
            []
        );
        // Cut short, look-alike letters, escaped.
        for text in [
            &whole[..whole.len() - 1],
            &whole[1..],
            &whole[..GUARD_SENTENCE_HEAD.len() + 1],
            GUARD_SENTENCE_HEAD,
            GUARD_SENTENCE_TAIL,
            &whole.replace("jest", "j\u{0435}st"),
            &whole.replace("ADR-077", "ADR\u{2011}077"),
            &whole.replace(' ', "\u{a0}"),
            &whole.replace(' ', "\\u0020"),
            &whole.replace("; ", ";\n"),
            &whole.to_uppercase(),
        ] {
            assert_eq!(one(text), [], "{text:?}");
        }
        // jest-worker's own texts for a dead worker name no rule.
        for text in [
            "A jest worker process (pid=42) was terminated by another process: signal=SIGKILL, \
             exitCode=null. Operating system logs may contain more information on why this \
             occurred.",
            "Jest worker encountered 4 child process exceptions, exceeding retry limit",
        ] {
            assert_eq!(one(text), [], "{text:?}");
        }
        // Inside a longer text, in the failure's text, in an errored case.
        assert_eq!(
            one(&format!("Error: {whole}\n    at Object.<anonymous>")),
            [(PlantCase::Crash, 1)]
        );
        let mut in_text = dead_file(crash.as_str(), "");
        in_text.failures[0].message = None;
        in_text.failures[0].text = whole.clone();
        in_text.outcome = CaseOutcome::Errored;
        assert_eq!(exits(vec![in_text]), [(PlantCase::Crash, 1)]);
        // A passed case's text is no failure of the file.
        let mut passed = dead_file(crash.as_str(), &whole);
        passed.outcome = CaseOutcome::Passed;
        assert_eq!(exits(vec![passed]), []);
        // Twice with one code is one entry; two codes are both kept.
        assert_eq!(
            exits(vec![
                dead_file(crash.as_str(), &format!("{whole} {whole}")),
                dead_file(crash.as_str(), &whole),
            ]),
            [(PlantCase::Crash, 1)]
        );
        assert_eq!(
            one(&format!("{whole}\n{}", sentence("2"))),
            [(PlantCase::Crash, 1), (PlantCase::Crash, 2)]
        );
        // The run by name keeps the failures' codes for its own file only.
        for (file, want) in [
            (&crash, vec![(PlantCase::Crash, 1)]),
            (&idle, vec![(PlantCase::Idle, 1)]),
            (&rel("test/other.test.js"), Vec::new()),
        ] {
            let name = " boneli guard crash";
            let chosen = Selection::Single {
                file: file.clone(),
                name: String::from(name),
            };
            let refused = Err(ReplicaError::Selection {
                detail: single_refusal_of_file_failure(file.as_str(), name),
                failures: dead_file(file.as_str(), &whole).failures,
            });
            match plant_run(refused, ReportNames::Spaced, &chosen, &guard) {
                PlantRun::FileFailedAlone { exits, .. } => assert_eq!(exits, want, "{file:?}"),
                other => panic!("{file:?}: {other:?}"),
            }
        }
    }

    /// ADR-105 D8, #397: a run without a report is the guard's stop only
    /// when its output holds one of the guard's two lines whole, with a
    /// count of 1 or more and no leading zero, on a line of its own. A
    /// count of 0, a line inside a longer one, both lines at once, a line
    /// in the error's detail only, a line the port's tail cut off, and a
    /// line in a run with no armed file give a run without a report. A
    /// line followed by more output is read.
    #[test]
    fn guard_line_is_read_whole() {
        let held = |count: &str| format!("{GUARD_LINE_HEAD}{count}{GUARD_HELD_NO_FILE}");
        let forced = |count: &str| format!("{GUARD_LINE_HEAD}{count}{GUARD_FORCED_EXIT}");
        let idle = rel("test/boneli-plant-guard-idle.test.js");
        let guard = [(&idle, PlantCase::Idle)];
        let chosen = Selection::File { file: idle.clone() };
        let no_report = |detail: &str, output: String| {
            Err(ReplicaError::NoReport {
                detail: String::from(detail),
                origin: crate::sandbox::FaultOrigin::Workload,
                output,
            })
        };
        let stop = |output: String| {
            plant_run(
                no_report("unit", output),
                ReportNames::Spaced,
                &chosen,
                &guard,
            )
        };
        let stopped = |line| PlantRun::GuardStopped { line };
        let filler = "Tests:       1 failed, 7 passed, 8 total\n".repeat(80);
        for (output, want) in [
            (held("1"), stopped(GuardLine::HeldNoFile)),
            (held("12"), stopped(GuardLine::HeldNoFile)),
            (forced("1"), stopped(GuardLine::ForcedExit)),
            (forced("12"), stopped(GuardLine::ForcedExit)),
            (format!("{}\n", held("1")), stopped(GuardLine::HeldNoFile)),
            (
                format!("{}\n{}\n", held("1"), held("2")),
                stopped(GuardLine::HeldNoFile),
            ),
            (
                format!("PASS test/a.test.js\n{}\n{filler}", forced("2")),
                stopped(GuardLine::ForcedExit),
            ),
            (held("0"), PlantRun::NoReport),
            (held("01"), PlantRun::NoReport),
            (held(""), PlantRun::NoReport),
            (held("-1"), PlantRun::NoReport),
            (held("1 "), PlantRun::NoReport),
            (format!("x{}", held("1")), PlantRun::NoReport),
            (format!(" {}", held("1")), PlantRun::NoReport),
            (format!("{} ", held("1")), PlantRun::NoReport),
            (format!("{}\r", held("1")), PlantRun::NoReport),
            (format!("{}.", forced("1")), PlantRun::NoReport),
            (
                format!("{}\n{}", held("1"), forced("1")),
                PlantRun::NoReport,
            ),
            (
                held("1")[GUARD_LINE_HEAD.len() / 2..].to_string(),
                PlantRun::NoReport,
            ),
            (sentence("1"), PlantRun::NoReport),
            (String::new(), PlantRun::NoReport),
        ] {
            assert_eq!(stop(output.clone()), want, "{output:?}");
        }
        // The port keeps the last TAIL_BYTES: a line ahead of them is gone.
        let long = format!("{}\n{}", held("1"), "x".repeat(crate::TAIL_BYTES));
        let tail = &long[long.len() - crate::TAIL_BYTES..];
        assert_eq!(stop(String::from(tail)), PlantRun::NoReport);
        // In the detail only.
        assert_eq!(
            plant_run(
                no_report(&held("1"), String::new()),
                ReportNames::Spaced,
                &chosen,
                &guard
            ),
            PlantRun::NoReport
        );
        // A run with no armed file (P1, P2) is never the guard's stop.
        assert_eq!(
            plant_run(
                no_report("unit", held("1")),
                ReportNames::Spaced,
                &chosen,
                &[]
            ),
            PlantRun::NoReport
        );
        // The line in another refusal's detail is a refused run.
        assert!(matches!(
            plant_run(
                Err(ReplicaError::Selection {
                    detail: held("1"),
                    failures: Vec::new(),
                }),
                ReportNames::Spaced,
                &chosen,
                &guard
            ),
            PlantRun::Refused { .. }
        ));
    }

    #[test]
    fn counted_layouts_cover_every_depth() {
        let run = |unique: &str| {
            let mut used = BTreeSet::new();
            (0..MAX_COUNTED_FILES)
                .map(|n| counted_layout(unique, n, &mut used))
                .collect::<Vec<_>>()
        };
        let a = run("6131");
        let all: BTreeSet<&String> = a
            .iter()
            .flat_map(|l| l.names.iter().chain(&l.suites))
            .collect();
        assert_eq!(all.len(), MAX_COUNTED_FILES * 11);
        let mut counts = BTreeSet::new();
        for name in &all {
            let words: Vec<&str> = name.split(' ').collect();
            counts.insert(words.len());
            assert!(words.iter().all(|w| NAME_WORDS.contains(w)), "{name}");
            assert!(!is_planted(name, &BTreeSet::new()), "{name}");
        }
        assert_eq!(counts, BTreeSet::from([5, 6, 7]));
        let mut seen = [[false; 4]; 7];
        for layout in &a {
            assert_eq!(layout.names.len(), 7);
            assert_eq!(layout.suites.len(), 4);
            let failing: BTreeSet<u8> = layout.depths[1..].iter().copied().collect();
            assert_eq!(failing, BTreeSet::from([0, 1, 2, 3]), "{:?}", layout.depths);
            assert!((1..=3).contains(&layout.depths[6]), "{:?}", layout.depths);
            for (k, d) in layout.depths.iter().enumerate() {
                seen[k][usize::from(*d)] = true;
            }
            let full = layout.full(ReportNames::Joined);
            let spaced = layout.full(ReportNames::Spaced);
            for (k, name) in layout.names.iter().enumerate() {
                let depth = usize::from(layout.depths[k]);
                let above: Vec<&str> = if k == 6 {
                    layout.suites[..depth - 1]
                        .iter()
                        .chain(&layout.suites[3..])
                        .map(String::as_str)
                        .collect()
                } else {
                    layout.suites[..depth].iter().map(String::as_str).collect()
                };
                // jest-junit's `{classname} {title}` (ADR-096, D6).
                assert_eq!(spaced[k], format!("{} {name}", above.join(" ")));
                let want = above
                    .into_iter()
                    .chain([name.as_str()])
                    .collect::<Vec<_>>()
                    .join(" > ");
                assert_eq!(full[k], want);
            }
        }
        for (k, depths) in seen.iter().enumerate() {
            let want = if k == 6 {
                [false, true, true, true]
            } else {
                [true; 4]
            };
            assert_eq!(*depths, want, "case {k}");
        }
        assert_eq!(run("6131"), a, "deterministic");
        let b = run("6132");
        let shared = b
            .iter()
            .flat_map(|l| l.names.iter().chain(&l.suites))
            .filter(|n| all.contains(n))
            .count();
        assert!(shared < 5, "{shared} of {} names shared", all.len());
        assert_ne!(
            a.iter().map(|l| l.depths).collect::<Vec<_>>(),
            b.iter().map(|l| l.depths).collect::<Vec<_>>()
        );
        // `1` and `5` share their low two bits, so a remainder of the
        // whole hash by 4 gave both runs the same pass-case depths.
        assert_ne!(
            a.iter().map(|l| l.depths[0]).collect::<Vec<_>>(),
            run("6135").iter().map(|l| l.depths[0]).collect::<Vec<_>>()
        );
        let mut words = NAME_WORDS.to_vec();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), NAME_WORDS.len());
        for template in [NODE_TEST.counted, VITEST.counted] {
            let block = named_block(template, &a[0]);
            assert!(!block.contains("boneli plant"), "{block}");
            for name in a[0].names.iter().chain(&a[0].suites) {
                assert_eq!(block.matches(&format!("\"{name}\"")).count(), 1, "{name}");
            }
            let d = a[0].depths;
            let depths = format!(
                "const depths = [{}, {}, {}, {}, {}, {}, {}];",
                d[0], d[1], d[2], d[3], d[4], d[5], d[6]
            );
            assert_eq!(block.matches(depths.as_str()).count(), 1, "{block}");
        }
        assert_eq!(MAX_COUNTED_FILES, 512);
    }

    /// Entries of the commit no block can be put into (ADR-072, D13;
    /// review run 3 of #273, finding 3): a symlink, a gitlink or a file at a
    /// path no file can be cited at that a runner's default names find, or
    /// only the configuration's suffixes route; nothing under
    /// `node_modules` and nothing else. A link counts only for a runner
    /// that runs one, and a runner on jest's haste map counts nothing it
    /// does not list (ADR-096, D6; review run 1 of #290 part 2, which saw
    /// jest 29.7.0 run none of `link.test.js`, `__tests__/linked.js` and
    /// `.hg/a.test.js`, and the builder refuse all three).
    #[test]
    fn unreachable_test_files_are_found() {
        let tree = |paths: &[&[u8]]| -> Vec<TreePath> {
            paths
                .iter()
                .map(|p| TreePath::parse(p).expect("a tree path"))
                .collect()
        };
        let suites = [info("unit", &[".test.ts"], 1), info("e2e", &[".e2e.ts"], 1)];
        let node = runner("node", &["*.test.js", "test/**/*.js"]);
        let others = tree(&[
            b"docs/link.md",
            b"node_modules/m/l.test.js",
            b"src/a\\b.test.js",
            b"src/x\xff.test.js",
            b"test/unit/linked.js",
            b"web/flow\\x.e2e.ts",
        ]);
        let links = tree(&[b"docs/link.md", b"test/unit/linked.js"]);
        let (named, routed) =
            unreachable_test_files(&others, &links, &suites, &[&node, &node], &[&node]);
        assert_eq!(
            named,
            [
                "src/a\\b.test.js",
                "src/x\u{fffd}.test.js",
                "test/unit/linked.js"
            ]
        );
        assert_eq!(routed, ["web/flow\\x.e2e.ts"]);
        let (named, routed) = unreachable_test_files(&[], &[], &suites, &[&node, &node], &[&node]);
        assert!(named.is_empty() && routed.is_empty());

        // jest: the entries the review measured, a symlink and a gitlink
        // at an uncitable path, and the same under suffixes the
        // configuration routes; only regular files the haste map lists.
        let jest = RunnerPlants::from(crate::JEST);
        let suites = [info("unit", &[".e2e.js"], 1)];
        let others = tree(&[
            b".hg/a\\b.test.js",
            b".hg/f\\x.e2e.js",
            b".sl/a\\b.test.js",
            b"__tests__/linked.js",
            b"link.test.js",
            b"mod.test.js",
            b"src/a\\b.test.js",
            b"src/l\\k.test.js",
            b"web/f\\x.e2e.js",
            b"web/l\\k.e2e.js",
        ]);
        let links = tree(&[
            b"__tests__/linked.js",
            b"link.test.js",
            b"mod.test.js",
            b"src/l\\k.test.js",
            b"web/l\\k.e2e.js",
        ]);
        let (named, routed) = unreachable_test_files(&others, &links, &suites, &[&jest], &[&jest]);
        assert_eq!(named, ["src/a\\b.test.js"]);
        assert_eq!(routed, ["web/f\\x.e2e.js"]);
        // The rule is per runner: beside a Node plan, whose names take
        // `*.test.js`, the symlinks Node runs count again.
        let node = runner("node", &["*.test.js"]);
        let (named, routed) =
            unreachable_test_files(&others, &links, &suites, &[&jest], &[&jest, &node]);
        assert_eq!(
            named,
            [
                "link.test.js",
                "mod.test.js",
                "src/a\\b.test.js",
                "src/l\\k.test.js"
            ]
        );
        assert_eq!(routed, ["web/f\\x.e2e.js"]);
    }

    /// A counted run's integrity detail names a token, or a mark beside
    /// one, only by their count (ADR-072, D13).
    #[test]
    fn integrity_details_hide_tokens() {
        let file = Counted {
            place: None,
            routed: None,
            file: rel("src/a.test.ts"),
            names: Vec::new(),
            full: Vec::new(),
            dir: String::from("src"),
            tokens: vec![
                String::from("a.test.ts-run-01-00-ab-0"),
                String::from("a.test.ts-run-01-01-cd-0"),
            ],
            token_paths: Vec::new(),
            suites: Vec::new(),
        };
        let shown = shown_paths(
            [
                "src/x.ts",
                "src/a.test.ts-run-01-00-ab-0",
                "src/a.test.ts-run-01-00-ab-0.flaky.seen",
                "src/a.test.ts",
                "src/a.test.ts-run-01-00-ab-01",
                // The later suite's token and its mark (#303).
                "src/a.test.ts-run-01-01-cd-0",
                "src/a.test.ts-run-01-01-cd-0.hook.seen",
            ]
            .into_iter(),
            core::slice::from_ref(&file),
        );
        assert_eq!(
            shown,
            "[\"src/a.test.ts\", \"src/a.test.ts-run-01-00-ab-01\", \"src/x.ts\"] and 4 of \
             the runner's own files"
        );
        // A detail of the adapter's that names a token counts it instead.
        let hidden = hide_tokens(
            "planting file 0 at \"src/a.test.ts-run-01-01-cd-0\": no space left",
            core::slice::from_ref(&file),
        );
        assert_eq!(
            hidden,
            "planting file 0 at \"src/<runner's own file>\": no space left (1 of the runner's \
             own files)"
        );
        assert_eq!(
            shown_paths(["b", "a"].into_iter(), &[file]),
            "[\"a\", \"b\"]"
        );
    }

    /// What the agent gets of a J7 refusal (ADR-072, D13): its run and one
    /// sentence; any other refusal as it is.
    #[test]
    fn counted_details_are_kept_from_the_agent() {
        let feedback = |refusal| AttemptFeedback {
            attempt: 1,
            config: EvidenceRef::parse("cfg").expect("a reference"),
            refusal,
            passed: Vec::new(),
            refused_hosts: Vec::new(),
            refused_hosts_left_out: 0,
        };
        let unsound = |rule, detail: &str| {
            AttemptRefusal::Unsound(boneli_domain::build_judge::Unsound {
                rule,
                suite: None,
                detail: String::from(detail),
            })
        };
        let detail = "run 2: the counted cases of the test file \"src/a.test.ts\" did not each \
                      run once: its timeout case ran 2 times";
        let got = for_the_agent(feedback(unsound(JudgeRule::Counted, detail)));
        let AttemptRefusal::Unsound(u) = &got.refusal else {
            panic!("{got:?}");
        };
        assert!(
            u.detail.starts_with("run 2: the runner's own checks"),
            "{}",
            u.detail
        );
        for hidden in ["a.test.ts", "timeout", "counted", "tok"] {
            assert!(!u.detail.contains(hidden), "{hidden}: {}", u.detail);
        }
        let odd = for_the_agent(feedback(unsound(JudgeRule::Counted, "run x: no")));
        let AttemptRefusal::Unsound(u) = &odd.refusal else {
            panic!("{odd:?}");
        };
        assert!(
            u.detail.starts_with("the runner's own checks"),
            "{}",
            u.detail
        );
        for kept in [
            feedback(unsound(JudgeRule::Repeat, detail)),
            feedback(AttemptRefusal::Step {
                step: TrialStep::Check,
                detail: String::from(detail),
            }),
        ] {
            assert_eq!(for_the_agent(kept.clone()), kept);
        }
    }

    /// The eight tally lines of one execution under `token`.
    fn cell(token: &str) -> Vec<String> {
        COUNTED_WORDS
            .iter()
            .map(|w| format!("{token} {w}"))
            .collect()
    }

    /// The counted cases of [`NAMES`] as one execution reports them.
    fn a_cases() -> Vec<TestCase> {
        let mut cases = vec![case(NAMES[0], CaseOutcome::Passed)];
        cases.extend(NAMES[1..].iter().map(|n| case(n, CaseOutcome::Failed)));
        cases
    }

    /// The counted cases of [`OTHER`] as one execution reports them.
    fn b_cases() -> Vec<TestCase> {
        let mut cases = vec![case(OTHER[0], CaseOutcome::Passed)];
        cases.extend(OTHER[1..].iter().map(|n| case(n, CaseOutcome::Failed)));
        cases
    }

    /// Two suites (#303): `unit` (index 0) and `zone` (index 1), and two
    /// test files, `src/a.test.ts` with the tokens `ta0` and `ta1` and the
    /// cases [`NAMES`], `src/b.test.ts` with `tb0` and `tb1` and
    /// [`OTHER`]; the tally's `lines`; each suite's report of its
    /// repository case (`adds`, `zones`) and `counted`, both exited 1;
    /// every mark of each token in `marked` is there.
    fn judged_two(lines: &[String], counted: [Vec<TestCase>; 2], marked: &[&str]) -> TrialResult {
        let suites = [
            info("unit", &[".test.ts"], 1),
            info("zone", &[".zone.ts"], 1),
        ];
        let files = [
            counted_file("src/a.test.ts", NAMES, &["ta0", "ta1"]),
            counted_file("src/b.test.ts", OTHER, &["tb0", "tb1"]),
        ];
        let [unit, zone] = counted;
        let run = |suite: &str, own: &str, mut cases: Vec<TestCase>| {
            cases.insert(0, case(own, CaseOutcome::Passed));
            crate::replica::SuiteRun {
                suite: String::from(suite),
                status: ExitStatus::Code(1),
                cases,
                refusals: crate::sandbox::Refusals::none(),
            }
        };
        let report = TestReport {
            runs: vec![run("unit", "adds", unit), run("zone", "zones", zone)],
            green: false,
        };
        let changes: Vec<Change> = marked
            .iter()
            .flat_map(|token| {
                ["flaky", "assertion", "uncaught", "timeout", "slow", "hook"]
                    .into_iter()
                    .map(move |w| Change {
                        path: format!("src/{token}.{w}.seen"),
                        before: None,
                        after: Some(boneli_domain::Entry {
                            kind: EntryKind::File,
                            data: Vec::new(),
                        }),
                    })
            })
            .collect();
        let record = TallyRecord {
            lines: lines.to_vec(),
            complete: true,
        };
        judge_counted(&suites, &files, &report, &changes, &record).0
    }

    fn planted_detail(result: TrialResult) -> String {
        match result {
            TrialResult::Refused {
                step: TrialStep::Planted,
                detail,
            } => detail,
            other => panic!("not refused as planted: {other:?}"),
        }
    }

    /// #303, ADR-082 D2: a file both suites run is counted once under
    /// each suite's token and green; a file only the last suite runs is
    /// counted there, the first suite's token silent.
    #[test]
    fn overlapping_suites_are_counted_per_suite() {
        let both = chained(&[cell("ta0"), cell("ta1")]);
        let green = TrialResult::Green {
            passed: vec![(String::from("unit"), 1), (String::from("zone"), 1)],
        };
        assert_eq!(
            judged_two(&both, [a_cases(), a_cases()], &["ta0", "ta1"]),
            green
        );
        let tail = chained(&[cell("ta0"), cell("ta1"), cell("tb1")]);
        assert_eq!(
            judged_two(
                &tail,
                [a_cases(), chained(&[a_cases(), b_cases()])],
                &["ta0", "ta1", "tb1"]
            ),
            green
        );
    }

    /// The parts one after another.
    fn chained<T: Clone>(parts: &[Vec<T>]) -> Vec<T> {
        parts.iter().flatten().cloned().collect()
    }

    /// #303, Design 4 (a): two executions in one suite never make up for
    /// none in the other, though the file's lines add up to one per suite.
    #[test]
    fn a_suite_short_of_a_shared_file_is_not_made_up_by_another() {
        let twice = chained(&[cell("ta0"), cell("ta0")]);
        let detail = planted_detail(judged_two(
            &twice,
            [chained(&[a_cases(), a_cases()]), a_cases()],
            &["ta0"],
        ));
        assert!(
            detail.contains("did not each run once: its load ran 2 times"),
            "{detail}"
        );
        assert!(detail.contains("in the suite \"unit\""), "{detail}");
    }

    /// #303, ADR-082 D2: lines are the cell of their token, not of the
    /// report that holds the file: lines under the first suite's token for
    /// a file only the second suite's report holds are refused.
    #[test]
    fn a_line_under_an_earlier_suites_token_is_refused() {
        let detail = planted_detail(judged_two(&cell("ta0"), [Vec::new(), a_cases()], &["ta0"]));
        assert!(
            detail.contains("\"returns the value\" of \"src/a.test.ts\" 0 times, where its tally lines say 1 in the suite \"unit\""),
            "{detail}"
        );
    }

    /// #303, ADR-082 D2: each suite's execution leaves the marks of its
    /// own token.
    #[test]
    fn marks_are_required_per_suite_token() {
        let both = chained(&[cell("ta0"), cell("ta1")]);
        let detail = planted_detail(judged_two(&both, [a_cases(), a_cases()], &["ta0"]));
        assert!(
            detail.contains("holds no mark of the counted case") && detail.contains("\"zone\""),
            "{detail}"
        );
    }

    /// A test file with real tokens of `suites` suites from
    /// [`counted_tokens`] beside it and their paths.
    fn with_tokens(path: &str, suites: usize) -> Counted {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let ids: Vec<String> = (0..suites).map(|k| format!("{:04x}", 0xffff - k)).collect();
        let tokens = counted_tokens(path, name, 1, &ids, 3).expect("tokens");
        let token_paths = tokens.iter().map(|t| rel(&joined(dir, t))).collect();
        Counted {
            place: None,
            routed: None,
            file: rel(path),
            names: Vec::new(),
            full: Vec::new(),
            dir: String::from(dir),
            tokens,
            token_paths,
            suites: Vec::new(),
        }
    }

    /// #303, ADR-082 D1: integrity B requires every later suite's token
    /// as an added empty regular file; one missing, written to or of
    /// another kind is counted, never named. The first suite's tokens are
    /// tracked files of the run's commit and fall under the tracked-file
    /// rule.
    #[test]
    fn later_tokens_are_checked_at_integrity() {
        let files = [with_tokens("src/a.test.ts", 3), with_tokens("b.test.ts", 3)];
        let added = |path: &RelativePath, kind: EntryKind, data: &[u8]| Change {
            path: String::from(path.as_str()),
            before: None,
            after: Some(boneli_domain::Entry {
                kind,
                data: data.to_vec(),
            }),
        };
        let sound: Vec<Change> = files
            .iter()
            .flat_map(|f| f.token_paths.iter().skip(1))
            .map(|p| added(p, EntryKind::File, b""))
            .collect();
        assert_eq!(later_tokens_problem(&files, &sound), None);
        let later = &files[0].token_paths[1];
        for (why, changes) in [
            (
                "removed",
                sound
                    .iter()
                    .filter(|c| c.path != later.as_str())
                    .cloned()
                    .collect(),
            ),
            (
                "written",
                sound
                    .iter()
                    .map(|c| {
                        if c.path == later.as_str() {
                            added(later, EntryKind::File, b"x")
                        } else {
                            c.clone()
                        }
                    })
                    .collect::<Vec<_>>(),
            ),
            (
                "executable",
                sound
                    .iter()
                    .map(|c| {
                        if c.path == later.as_str() {
                            added(later, EntryKind::Executable, b"")
                        } else {
                            c.clone()
                        }
                    })
                    .collect(),
            ),
        ] {
            let detail = later_tokens_problem(&files, &changes).expect(why);
            assert!(
                detail.contains("no longer holds 1 of the runner's own files"),
                "{why}: {detail}"
            );
            assert!(!detail.contains("-run-"), "{why}: {detail}");
        }
    }

    /// #303, ADR-082 D1: the 16 tokens beside one file sort in suite
    /// order, `09` before `10`, whatever their ids: equal ones, and a
    /// first suite's `ffff…` before a second's `0000…`.
    #[test]
    fn counted_tokens_sort_by_suite() {
        let check = |ids: Vec<String>| {
            let tokens = counted_tokens("a.test.ts", "a.test.ts", 7, &ids, 12).expect("tokens");
            assert_eq!(tokens.len(), ids.len());
            let mut sorted = tokens.clone();
            sorted.sort();
            assert_eq!(sorted, tokens, "{ids:?}");
            assert_eq!(
                tokens.iter().max(),
                tokens.last(),
                "the block takes the last suite's"
            );
            tokens
        };
        let reversed: Vec<String> = (0..MAX_BUILD_SUITES)
            .map(|k| format!("{:08x}", u32::MAX - u32::try_from(k).unwrap_or(0)))
            .collect();
        let tokens = check(reversed);
        assert!(tokens[9].starts_with("a.test.ts-run-07-09-"), "{tokens:?}");
        assert!(tokens[10].starts_with("a.test.ts-run-07-10-"), "{tokens:?}");
        check(vec![String::from("abc"); MAX_BUILD_SUITES]);
        check(vec![String::from("ffffffff"), String::from("00000000")]);
    }

    /// #303, ADR-082 D1, D2: every token of a run names its file and suite
    /// back ([`token_cells`]), for all 16 suites and files at the root and
    /// nested, each a path beside its file.
    #[test]
    fn counted_tokens_round_trip() {
        let files = [
            with_tokens("root.test.ts", MAX_BUILD_SUITES),
            with_tokens("src/deep/x.test.ts", MAX_BUILD_SUITES),
        ];
        let cells = token_cells(&files);
        assert_eq!(cells.len(), 2 * MAX_BUILD_SUITES);
        for (i, file) in files.iter().enumerate() {
            let name = file.file.as_str().rsplit('/').next().unwrap_or("");
            for (k, token) in file.tokens.iter().enumerate() {
                assert_eq!(cells.get(token.as_str()), Some(&(i, k)), "{token}");
                assert!(
                    token.starts_with(&format!("{name}-run-01-{k:02}-")),
                    "{token}"
                );
                assert_eq!(file.token_paths[k].as_str(), joined(&file.dir, token));
            }
        }
    }

    /// #303: every suite's token meets D12's line bound, not only the
    /// first: a longest line of 256 bytes passes, of 257 fails the job.
    #[test]
    fn every_suites_token_meets_the_line_bound() {
        // `<name>-run-01-kk-<id>-0` is the name and 15 bytes with a
        // two-byte id; ` assertion` adds 10.
        let name = "n".repeat(MAX_TALLY_LINE_BYTES - 15 - 10);
        let fits = [String::from("ab"), String::from("cd")];
        let tokens = counted_tokens("f", &name, 1, &fits, 0).expect("256 bytes fit");
        assert!(tokens.iter().all(|t| t.len() + 10 == MAX_TALLY_LINE_BYTES));
        let longer = [String::from("ab"), String::from("cde")];
        let error = counted_tokens("f", &name, 1, &longer, 0).expect_err("257 bytes");
        assert!(error.contains("a 257-byte tally line"), "{error}");
    }

    /// #303, ADR-082 D3: first fit in suite order over edges in either
    /// direction.
    #[test]
    fn plant_groups_follow_the_overlap() {
        let edges = |pairs: &[(usize, usize)]| pairs.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(plant_groups(3, &edges(&[])), [vec![0, 1, 2]]);
        // Cal.diy: timezone, integration, unit; unit runs timezone's files.
        assert_eq!(plant_groups(3, &edges(&[(0, 2)])), [vec![0, 1], vec![2]]);
        assert_eq!(plant_groups(3, &edges(&[(2, 0)])), [vec![0, 1], vec![2]]);
        // A chain A-B, B-C.
        assert_eq!(
            plant_groups(3, &edges(&[(0, 1), (1, 2)])),
            [vec![0, 2], vec![1]]
        );
        assert_eq!(
            plant_groups(3, &edges(&[(1, 0), (2, 1)])),
            [vec![0, 2], vec![1]]
        );
        assert_eq!(
            plant_groups(3, &edges(&[(0, 1), (0, 2), (1, 2)])),
            [vec![0], vec![1], vec![2]]
        );
        assert_eq!(plant_groups(0, &edges(&[])), Vec::<Vec<usize>>::new());
    }

    /// #303, ADR-082 D3: a suite's places are the files routed to it that
    /// ran in it; a file that ran only under another suite gives none, and
    /// is an overlap.
    #[test]
    fn covered_counts_files_run_by_their_own_suite() {
        let suites = [
            info("tz", &[".tz.test.ts"], 1),
            info("unit", &[".test.ts"], 1),
        ];
        let place = |suffix: &str| Place {
            dir: String::from("src"),
            suffix: String::from(suffix),
        };
        let mut zone = with_tokens("src/z.tz.test.ts", 2);
        zone.routed = Some(0);
        zone.place = Some((0, place(".tz.test.ts")));
        let mut unit = with_tokens("src/u.test.ts", 2);
        unit.routed = Some(1);
        unit.place = Some((1, place(".test.ts")));
        let counted = [zone, unit];
        let only_under_unit = [(0, 1), (1, 1)];
        assert_eq!(
            covered_of(&suites, &counted, &only_under_unit),
            [
                (String::from("tz"), Vec::new()),
                (String::from("unit"), vec![place(".test.ts")])
            ]
        );
        assert_eq!(overlap_of(&counted, &only_under_unit), edges_of(&[(0, 1)]));
        let both = [(0, 0), (0, 1), (1, 1)];
        assert_eq!(
            covered_of(&suites, &counted, &both),
            [
                (String::from("tz"), vec![place(".tz.test.ts")]),
                (String::from("unit"), vec![place(".test.ts")])
            ]
        );
        assert_eq!(overlap_of(&counted, &[(0, 0), (1, 1)]), edges_of(&[]));
    }

    fn edges_of(pairs: &[(usize, usize)]) -> BTreeSet<(usize, usize)> {
        pairs.iter().copied().collect()
    }

    /// The pick of a place is FNV-1a of the parts, modulo their number.
    #[test]
    fn picks_are_fnv_of_the_parts() {
        assert_eq!(fnv(&[]), 0xcbf2_9ce4_8422_2325);
        assert_ne!(fnv(&[b"ab", b"c"]), fnv(&[b"a", b"bc"]));
        for n in 1..10 {
            assert!(pick(&[b"id", b"unit"], n) < n);
        }
        assert_eq!(pick(&[b"x"], 0), 0);
    }
}
