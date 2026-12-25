//! The `RunBench` corpus (ADR-100, D8 and D9; ADR-004, D7): invented
//! cases built by `BuildCase` on the in-memory adapters, then rounds of
//! `RunBench` over them, each hand-written scenario and, for every port
//! call the bases in [`fault_bases`] make, one scenario per way that call
//! can fail. [`render`] prints every played scenario, which the replay
//! gate compares across processes.
//!
//! The rig's verifier is no script: [`Judge`] reads the trees from the
//! case repository and judges a test and a fix as `ReplicaVerifier` does
//! where that matters here (a test must be one new file, a fix must hold
//! the test unchanged and change something beside it, a citation is
//! compared with its line). Its test passes when the tree's `lib/sum.js`
//! has the correct loop bound (or the text a test line [`WANTS`]) and
//! every file a [`NEEDS`] line of it names holds that line's text, fails
//! on an assertion when it has the buggy one, and errors otherwise. The
//! case repository's git refuses to create a file where the tree holds
//! one at, above or beneath its path, as `git apply --cached` does, where
//! the memory adapter would overwrite it. The agent ([`BenchAgent`]) answers
//! from fixed answers, the measured ones or a control's, and records every
//! request it gets. Every case here is invented; none is a real
//! benchmark case.

use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use boneli_app::{
    Agent, BaselineScope, BuildCase, Built, Case, CaseRig, CaseRigs, CaseView, Cases, CasesError,
    CheckoutId, Clock, CommitInfo, ControlAnswers, EventStore, Evidence, EvidenceError,
    FaultOrigin, FixRequest, Forge, ForgeRef, Git, GitError, Ids, JobFailure, PullRequest,
    RelativePath, RepoUrl, ReproductionRequest, RigFailure, RootCauseReport, RootCauseRequest,
    Round, RoundAgent, RoundReport, RunBench, RunBenchError, RunLog, RunStart, SourceStamp,
    StoreError, SuiteInfo, TreeFiles, TreePath, TriageReport, TriageRequest, TruthText, Verifier,
    WorkspaceChanges, Written,
};
use boneli_domain::{
    Budget, CaseId, Citation, CitationStatus, CommitSha, Date, EntryKind, EvidenceRef, FixChecks,
    Patch, PatchLimits, RunEvent, RunId, TestStatus, Ticket, TriageVerdict, UnreadablePath,
};
use boneli_memory::{
    GitCommit, MemoryCase, MemoryCases, MemoryEventStore, MemoryEvidence, MemoryGit, SequentialIds,
    StepClock, Tree, pack_diff, unpack_tree,
};

use crate::app::{
    AGENT_COST, FAULT, every_evidence_error, every_git_error, every_store_error, transcript,
};
use crate::case_app::{
    CORRECT, INJECTED, ORACLE_PATH, REAL, REPO, case_id, commits, diff_changes, every_cases_error,
    holds_test, injected_case, passing, real_case, sha, tree_path, without_the_test,
};

/// The path of the measured agent's reproduction test.
pub const AGENT_TEST_PATH: &str = "test/cart.test.js";

/// The measured agent's reproduction test: a sum test of its own.
pub const AGENT_TEST: &str = "import { sum } from \"../lib/sum.js\";\n\
expect(sum([1, 1])).toBe(2);\n";

/// A commit of the case repository that no build pushed: the real
/// case's fixed tree with a changed `package.json`.
pub const DEPENDENCY_FIXED: &str = "4444444444444444444444444444444444444444";

/// A commit of the case repository that only [`split_case`] uses: the
/// buggy tree with [`RATE`] beside it.
pub const SPLIT_SOURCE: &str = "5555555555555555555555555555555555555555";

/// The path and content of the second module of [`split_case`].
pub const RATE: (&str, &str) = (
    "lib/rate.js",
    "// The tax rate of a list.\n\
export const rate = 21;\n\
// Rounds to cents.\n\
export const cents = 10;\n",
);

/// [`RATE`] as the case's fix leaves it.
pub const RATE_FIXED: &str = "// The tax rate of a list.\n\
export const rate = 0.21;\n\
// Rounds to cents.\n\
export const cents = 100;\n";

/// A real case whose fix changes two files and whose truth is three
/// spans, two in the first of them: the spans and files of a case are
/// more than one, and the oracle tests the second file alone, so a decoy
/// made from the fixed tree would pass.
pub fn split_case() -> MemoryCase {
    let mut case = real_case();
    case.text.commit = String::from(SPLIT_SOURCE);
    let span = |path: &str, line: u32, label: &str| TruthText {
        path: String::from(path),
        start: line,
        end: line,
        label: String::from(label),
    };
    case.text.truth = vec![
        span(RATE.0, 2, "rate"),
        span("lib/sum.js", 4, "loop bound"),
        span(RATE.0, 4, "cents"),
    ];
    case.fix = Some(pack_diff(&[
        (tree_path(RATE.0), Some(RATE_FIXED.as_bytes().to_vec())),
        (tree_path("lib/sum.js"), Some(CORRECT.as_bytes().to_vec())),
    ]));
    case
}

/// The case repository's commits: the corpus's two, [`DEPENDENCY_FIXED`]
/// and [`SPLIT_SOURCE`].
pub fn repository() -> Vec<GitCommit> {
    let mut all = commits();
    let source = all[0].clone();
    let mut files = source.files;
    files.insert(tree_path(RATE.0), RATE.1.as_bytes().to_vec());
    all.push(GitCommit {
        sha: sha(SPLIT_SOURCE),
        files,
        ..source
    });
    all.push(GitCommit {
        repo: RepoUrl::new(String::from(REPO)),
        sha: sha(DEPENDENCY_FIXED),
        files: [
            ("lib/sum.js", CORRECT),
            (
                "package.json",
                "{ \"name\": \"widgets\", \"type\": \"module\", \"private\": true }\n",
            ),
        ]
        .iter()
        .map(|(p, c)| (tree_path(p), c.as_bytes().to_vec()))
        .collect(),
    });
    all
}

/// The model every round names.
pub const MODEL: &str = "model-x";

/// The cutoff of the measured rounds: a day before the real case's fix
/// landed (2026-01-15).
pub const CUTOFF: &str = "2026-01-14";

/// Every port call `RunBench` makes, itself or through `DebugTicket`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BenchCall {
    /// `Cases::ids`.
    Ids,
    /// `Cases::read`.
    Read,
    /// `CaseRigs::check`.
    RigCheck,
    /// `CaseRigs::open`.
    RigOpen,
    /// `CaseRig::close`.
    RigClose,
    /// `Verifier::check_reproduction`.
    CheckReproduction,
    /// `Verifier::verify_citations`.
    VerifyCitations,
    /// `Verifier::verify_fix`.
    VerifyFix,
    /// `Agent::triage`.
    Triage,
    /// `Agent::write_reproduction`.
    WriteReproduction,
    /// `Agent::analyze_root_cause`.
    AnalyzeRootCause,
    /// `Agent::write_fix`.
    WriteFix,
    /// `Forge::post_questions`.
    PostQuestions,
    /// `Forge::open_pull_request`.
    OpenPullRequest,
    /// `EventStore::create`.
    Create,
    /// `EventStore::append`.
    Append,
    /// `EventStore::load`.
    Load,
    /// `Evidence::put`.
    Put,
    /// `Evidence::get`.
    Get,
    /// `Git::fetch_base`.
    FetchBase,
    /// `Git::read`.
    GitRead,
    /// `Git::files`.
    Files,
    /// `Git::with_files`.
    WithFiles,
    /// `Git::snapshot`.
    Snapshot,
    /// `Git::diff`.
    Diff,
    /// `Git::changes_between`.
    ChangesBetween,
    /// `Git::apply`.
    Apply,
    /// `Git::patch_between`.
    PatchBetween,
    /// `Git::push`.
    Push,
    /// `Clock::now_ms`.
    Now,
    /// `Ids::run_id`.
    RunIdCall,
}

/// How an injected fault fails a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchFaultKind {
    /// A `Cases` call returns this error.
    Cases(CasesError),
    /// A git call returns this error.
    Git(GitError),
    /// The rig fails to open with this origin.
    Rig(FaultOrigin),
    /// A job port fails, with this origin where it has one.
    Fails(Option<FaultOrigin>),
    /// An event-store call returns this error.
    Store(StoreError),
    /// An evidence call returns this error.
    Evidence(EvidenceError),
    /// The clock reads 1 ms below its previous reading.
    Backwards,
}

impl BenchFaultKind {
    /// The kind's name in scenario names.
    pub fn name(&self) -> String {
        let debug = match self {
            BenchFaultKind::Cases(e) => format!("cases-{e:?}"),
            BenchFaultKind::Git(e) => format!("git-{e:?}"),
            BenchFaultKind::Rig(origin) => format!("rig-{origin:?}"),
            BenchFaultKind::Fails(None) => String::from("fails"),
            BenchFaultKind::Fails(Some(origin)) => format!("fails-{origin:?}"),
            BenchFaultKind::Store(e) => format!("store-{e:?}"),
            BenchFaultKind::Evidence(e) => format!("evidence-{e:?}"),
            BenchFaultKind::Backwards => String::from("backwards"),
        };
        debug
            .split([' ', '{', '('])
            .next()
            .unwrap_or_default()
            .to_lowercase()
    }
}

impl BenchCall {
    /// Every way this call can fail.
    pub fn fault_kinds(self) -> Vec<BenchFaultKind> {
        match self {
            BenchCall::Ids | BenchCall::Read => every_cases_error()
                .into_iter()
                .map(BenchFaultKind::Cases)
                .collect(),
            BenchCall::RigCheck | BenchCall::RigOpen => vec![
                BenchFaultKind::Rig(FaultOrigin::Host),
                BenchFaultKind::Rig(FaultOrigin::Workload),
            ],
            BenchCall::CheckReproduction | BenchCall::VerifyCitations | BenchCall::VerifyFix => {
                vec![
                    BenchFaultKind::Fails(None),
                    BenchFaultKind::Fails(Some(FaultOrigin::Workload)),
                    BenchFaultKind::Fails(Some(FaultOrigin::Host)),
                ]
            }
            BenchCall::Triage
            | BenchCall::WriteReproduction
            | BenchCall::AnalyzeRootCause
            | BenchCall::WriteFix
            | BenchCall::PostQuestions
            | BenchCall::OpenPullRequest => vec![BenchFaultKind::Fails(None)],
            BenchCall::Create | BenchCall::Append | BenchCall::Load => every_store_error()
                .into_iter()
                .map(BenchFaultKind::Store)
                .collect(),
            BenchCall::Put | BenchCall::Get => every_evidence_error()
                .into_iter()
                .map(BenchFaultKind::Evidence)
                .collect(),
            BenchCall::FetchBase
            | BenchCall::GitRead
            | BenchCall::Files
            | BenchCall::WithFiles
            | BenchCall::Snapshot
            | BenchCall::Diff
            | BenchCall::ChangesBetween
            | BenchCall::Apply
            | BenchCall::PatchBetween
            | BenchCall::Push => every_git_error()
                .into_iter()
                .map(BenchFaultKind::Git)
                .collect(),
            BenchCall::Now => vec![BenchFaultKind::Backwards],
            BenchCall::RigClose | BenchCall::RunIdCall => Vec::new(),
        }
    }
}

/// One injected fault: the `occurrence`-th recorded call (from 1) of
/// `call` fails as `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchFault {
    /// The call.
    pub call: BenchCall,
    /// Which of its calls.
    pub occurrence: usize,
    /// How it fails.
    pub kind: BenchFaultKind,
}

/// What a round of a scenario is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundSpec {
    /// The agent.
    pub agent: RoundAgent,
    /// The cutoff, `YYYY-MM-DD`.
    pub cutoff: Option<String>,
    /// The patch limits.
    pub limits: PatchLimits,
    /// Whether a measured round takes the calibration of the last oracle
    /// round played before it.
    pub calibrated: bool,
}

impl RoundSpec {
    /// A round of `agent`, calibrated, at [`CUTOFF`], with the default
    /// patch limits.
    pub fn of(agent: RoundAgent) -> RoundSpec {
        RoundSpec {
            agent,
            cutoff: Some(String::from(CUTOFF)),
            limits: PatchLimits::DEFAULT,
            calibrated: true,
        }
    }
}

/// How the measured agent answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measured {
    /// The reproduction test's path and content.
    pub test: (String, String),
    /// The citation's path, line and quote; its commit is the request's
    /// base.
    pub citation: (String, u32, String),
    /// Extra files its test adds, beside the test itself.
    pub beside_test: Vec<(String, String)>,
    /// Extra files its fix writes, beside `lib/sum.js` and its test.
    pub extra: Vec<(String, String)>,
    /// The `lib/sum.js` its fix writes.
    pub sum: String,
    /// The model ids its rig reports in the agent's usage
    /// (`CaseRig::reported_models`, ADR-115 D5); empty, as a scripted
    /// agent's.
    pub models: Vec<String>,
    /// The model ids a control's rig reports: empty, as a control runs
    /// no model; a test sets them to show that a control round is held
    /// to no model whatever its rig reports (ADR-115, D5).
    pub control_models: Vec<String>,
    /// The suites of its rig's replica (`CaseRig::suites`): empty, none
    /// declares a part.
    pub suites: Vec<SuiteInfo>,
}

impl Measured {
    /// The agent that reproduces, cites the bug's line and fixes it.
    pub fn good() -> Measured {
        Measured {
            test: (String::from(AGENT_TEST_PATH), String::from(AGENT_TEST)),
            citation: (
                String::from("lib/sum.js"),
                4,
                String::from("  for (let i = 0; i <= items.length; i++) {"),
            ),
            beside_test: Vec::new(),
            extra: Vec::new(),
            sum: String::from(CORRECT),
            models: Vec::new(),
            control_models: Vec::new(),
            suites: Vec::new(),
        }
    }

    /// Its answers as a control's are: the test, the analysis, the
    /// citation at `base` and the fix with the test.
    fn answers(&self, base: &CommitSha) -> Answers {
        let pack = |mut files: Vec<(String, String)>| {
            files.sort();
            files.dedup_by(|a, b| a.0 == b.0);
            pack_diff(
                &files
                    .iter()
                    .map(|(p, c)| (tree_path(p), Some(c.as_bytes().to_vec())))
                    .collect::<Vec<_>>(),
            )
        };
        let mut test = vec![self.test.clone()];
        test.extend(self.beside_test.iter().cloned());
        let mut files = test.clone();
        files.push((String::from("lib/sum.js"), self.sum.clone()));
        files.extend(self.extra.iter().cloned());
        Answers {
            questions: Vec::new(),
            test: pack(test),
            analysis: b"The loop runs one past the end.".to_vec(),
            citations: vec![Citation {
                path: self.citation.0.clone(),
                line: self.citation.1,
                sha: base.clone(),
                quote: self.citation.2.clone(),
            }],
            fix: pack(files),
        }
    }
}

/// One named scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchScenario {
    /// Unique, `[a-z0-9-]+`.
    pub name: String,
    /// The stored cases, by name.
    pub cases: Vec<(String, MemoryCase)>,
    /// The cases `BuildCase` builds before the rounds, unrecorded.
    pub build: Vec<String>,
    /// Rounds played before recording starts (an oracle round whose
    /// calibration a recorded measured round takes, say).
    pub setup: Vec<RoundSpec>,
    /// Cases stored and built after the setup rounds, before recording
    /// starts: added since the calibration.
    pub late: Vec<(String, MemoryCase)>,
    /// The recorded rounds.
    pub rounds: Vec<RoundSpec>,
    /// How the measured agent answers.
    pub measured: Measured,
    /// The injected faults.
    pub faults: Vec<BenchFault>,
    /// For a fault-matrix scenario, the hand-written scenario it varies.
    pub base: Option<String>,
    /// A change to every case `Cases::read` hands out after the build (an
    /// adapter whose stamp missed an edit), by the name of the change.
    pub tamper: Option<Tamper>,
    /// A change made to a stored case's sources after the build, so its
    /// record is stale.
    pub edit_after_build: Option<String>,
    /// Probe records written through `Cases::write_probe` after the setup
    /// rounds and the late cases, by case name (ADR-115, D3): a write
    /// keeps the stamp, so a calibration still holds the case.
    pub written: Vec<(String, boneli_domain::Probe)>,
}

/// A change `Cases::read` makes to the case it hands out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// The ticket body holds the fixed line.
    LeakyBody,
    /// The record's fixed commit is [`DEPENDENCY_FIXED`], whose tree
    /// also changes `package.json`: a record edited by hand, which
    /// `RunBench` trusts as the cache it is.
    DependencyFix,
    /// [`REAL`] reads at another stamp, its build record kept: a case
    /// edited and built again since the calibration.
    Restamped,
}

/// What the corpus's agent answers.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Answers {
    questions: Vec<String>,
    test: Vec<u8>,
    analysis: Vec<u8>,
    citations: Vec<Citation>,
    fix: Vec<u8>,
}

/// Everything a played scenario left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchPlayed {
    /// Each recorded round's result, in order.
    pub results: Vec<Result<RoundReport, RunBenchError>>,
    /// Every recorded port call.
    pub calls: Vec<BenchCall>,
    /// Every rig opened: the view's case id, and the `Debug` of the
    /// control answers it got.
    pub opened: Vec<(String, Option<String>)>,
    /// How many rigs were closed.
    pub closed: usize,
    /// Every request an agent got, in its `Debug` form.
    pub agent_requests: Vec<String>,
    /// Every request the verifier got: the call, the commit and the
    /// test's path.
    pub verifier_requests: Vec<String>,
    /// Every diff `verify_fix` got.
    pub fix_diffs: Vec<FixDiff>,
    /// The baseline scope of every pull request, in order.
    pub scopes: Vec<Vec<BaselineScope>>,
    /// The run logs, in the order the runs were created.
    pub logs: Vec<(RunId, RunLog)>,
}

#[derive(Debug, Default)]
struct Recorder {
    faults: Vec<BenchFault>,
    active: Mutex<bool>,
    calls: Mutex<Vec<BenchCall>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Recorder {
    fn record(&self, call: BenchCall) -> Option<BenchFaultKind> {
        if !*lock(&self.active) {
            return None;
        }
        let mut calls = lock(&self.calls);
        calls.push(call);
        let occurrence = calls.iter().filter(|c| **c == call).count();
        self.faults
            .iter()
            .find(|f| f.call == call && f.occurrence == occurrence)
            .map(|f| f.kind.clone())
    }

    fn git<T>(
        &self,
        call: BenchCall,
        run: impl FnOnce() -> Result<T, GitError>,
    ) -> Result<T, GitError> {
        match self.record(call) {
            Some(BenchFaultKind::Git(error)) => Err(error),
            _ => run(),
        }
    }

    fn job<T>(
        &self,
        call: BenchCall,
        run: impl FnOnce() -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let result = run();
        match self.record(call) {
            Some(BenchFaultKind::Fails(origin)) => {
                let failure = JobFailure::new("injected failure", "exit status 70", 700);
                Err(match origin {
                    Some(origin) => failure.with_origin(origin),
                    None => failure,
                })
            }
            _ => result,
        }
    }
}

struct RecordingCases<'a> {
    inner: MemoryCases,
    recorder: &'a Recorder,
    tamper: Mutex<Option<Tamper>>,
}

impl Cases for RecordingCases<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        match self.recorder.record(BenchCall::Ids) {
            Some(BenchFaultKind::Cases(e)) => Err(e),
            _ => self.inner.ids(),
        }
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        if let Some(BenchFaultKind::Cases(e)) = self.recorder.record(BenchCall::Read) {
            return Err(e);
        }
        let mut case = self.inner.read(id)?;
        let tamper = *lock(&self.tamper);
        match tamper {
            Some(Tamper::LeakyBody) => {
                case.visible = boneli_domain::Visible::new(
                    case.visible.id().clone(),
                    case.visible.ticket().source,
                    case.visible.ticket().title.clone(),
                    String::from("Should it be for (let i = 0; i < items.length; i++) { instead?"),
                    case.visible.commit().clone(),
                )
                .unwrap_or_else(|e| panic!("the tampered ticket: {e:?}"));
            }
            Some(Tamper::DependencyFix) => {
                if let Some(built) = &mut case.built {
                    built.fixed = sha(DEPENDENCY_FIXED);
                }
            }
            Some(Tamper::Restamped) if case.visible.id().as_str() == REAL => {
                case.stamp = SourceStamp::new(b"edited and built again".to_vec());
            }
            Some(Tamper::Restamped) => {}
            None => {}
        }
        Ok(case)
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.inner.write_built(id, stamp, built)
    }

    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &boneli_domain::Probe,
    ) -> Result<(), CasesError> {
        self.inner.write_probe(id, stamp, probe)
    }
}

struct RecordingGit<'a> {
    inner: MemoryGit,
    recorder: &'a Recorder,
}

impl Git for RecordingGit<'_> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        self.recorder
            .git(BenchCall::FetchBase, || self.inner.fetch_base(repo, base))
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        self.recorder
            .git(BenchCall::GitRead, || self.inner.read(c, p))
    }
    fn files(&self, c: &CheckoutId) -> Result<TreeFiles, GitError> {
        self.recorder.git(BenchCall::Files, || self.inner.files(c))
    }
    fn with_files(
        &self,
        c: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.recorder
            .git(BenchCall::WithFiles, || self.inner.with_files(c, files))
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.recorder
            .git(BenchCall::Snapshot, || self.inner.snapshot(c))
    }
    fn diff(&self, c: &CheckoutId, w: &[u8]) -> Result<Vec<u8>, GitError> {
        self.recorder.git(BenchCall::Diff, || self.inner.diff(c, w))
    }
    fn changes_between(&self, a: &[u8], b: &[u8]) -> Result<WorkspaceChanges, GitError> {
        self.recorder.git(BenchCall::ChangesBetween, || {
            self.inner.changes_between(a, b)
        })
    }
    fn apply(&self, c: &CheckoutId, d: &[u8]) -> Result<CheckoutId, GitError> {
        self.recorder.git(BenchCall::Apply, || {
            let tree = self.inner.snapshot(c)?;
            let tree = unpack_tree(&tree).map_err(|detail| GitError::Failed { detail })?;
            if let Some(path) = refused_creation(&tree, d) {
                return Err(GitError::Failed {
                    detail: format!("{path}: already exists in the tree"),
                });
            }
            self.inner.apply(c, d)
        })
    }
    fn patch_between(
        &self,
        a: &CheckoutId,
        b: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        let patch = self
            .recorder
            .git(BenchCall::PatchBetween, || self.inner.patch_between(a, b))?;
        Ok(patch.map(|mut patch| {
            for change in &mut patch.changes {
                for side in [&mut change.before, &mut change.after] {
                    if let Some(entry) = side
                        && let Some(target) = entry.data.strip_prefix(LINK.as_bytes())
                    {
                        entry.data = target.to_vec();
                        entry.kind = EntryKind::Symlink;
                    }
                }
            }
            patch
        }))
    }
    fn push(
        &self,
        c: &CheckoutId,
        b: &boneli_app::BranchName,
        i: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.recorder
            .git(BenchCall::Push, || self.inner.push(c, b, i))
    }
}

/// The first path `diff` creates that `tree` holds already, or holds a file
/// above or beneath: `git apply --cached`, the git adapter's `apply`,
/// refuses such a creation, where the memory adapter overwrites. The
/// memory format does not say whether a change creates its file, so a
/// path that no commit of [`repository`] holds counts as created: every
/// diff of the corpus is made against one of those commits or the base of
/// a case, which holds the same paths.
fn refused_creation(tree: &Tree, diff: &[u8]) -> Option<String> {
    let sources = repository();
    let under = |inner: &[u8], outer: &[u8]| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
    };
    diff_changes(diff)?
        .into_iter()
        .filter(|(_, after)| after.is_some())
        .map(|(path, _)| path)
        .filter(|path| {
            let held = |c: &GitCommit| c.files.keys().any(|p| p.as_bytes() == path.as_slice());
            !sources.iter().any(held)
        })
        .find(|path| {
            tree.keys()
                .any(|p| under(p.as_bytes(), path) || under(path, p.as_bytes()))
        })
        .map(|path| String::from_utf8_lossy(&path).into_owned())
}

/// What a file of the corpus starts with to stand for a symlink to the
/// text after it: the memory adapter's trees hold files only, so the
/// recording git reports such a file as a symlink in every patch.
pub const LINK: &str = "symlink to: ";

/// How the corpus's sum test fares on a tree.
fn status_on(tree: &Tree, test: &[u8]) -> TestStatus {
    if !test.windows(4).any(|w| w == b"sum(") {
        return TestStatus::Passed;
    }
    let sum = tree
        .get(&tree_path("lib/sum.js"))
        .cloned()
        .unwrap_or_default();
    let holds = |needle: &[u8]| sum.windows(needle.len()).any(|w| w == needle);
    let wants = marked(test, WANTS).unwrap_or_else(|| String::from("i < items.length"));
    let needs_hold = String::from_utf8_lossy(&sum).lines().all(|line| {
        let Some((path, text)) = line.strip_prefix(NEEDS).and_then(|r| r.split_once(' ')) else {
            return true;
        };
        tree.get(&tree_path(path))
            .is_some_and(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    });
    if holds(wants.as_bytes()) && needs_hold {
        TestStatus::Passed
    } else if holds(b"i <= items.length") {
        TestStatus::FailedOnAssertion
    } else {
        TestStatus::Errored
    }
}

/// A diff `verify_fix` got, as its changes: each path and its content
/// after (`None`: removed), lossy UTF-8.
pub type FixDiff = Vec<(String, Option<String>)>;

/// A test line `// wants: <text>`: the test passes only when `lib/sum.js`
/// holds that text (by default the correct loop bound).
pub const WANTS: &str = "// wants: ";

/// A `lib/sum.js` line `// needs: <path> <text>`: a test of it passes only
/// while the file at `<path>` holds `<text>`, as a fix that reads its own
/// test file would.
pub const NEEDS: &str = "// needs: ";

fn marked(file: &[u8], prefix: &str) -> Option<String> {
    String::from_utf8_lossy(file)
        .lines()
        .find_map(|line| line.strip_prefix(prefix).map(String::from))
}

fn refused(detail: &str) -> JobFailure {
    JobFailure::new(detail, "refused", 0).with_origin(FaultOrigin::Workload)
}

/// The rig's verifier: judges trees of the case repository (see the
/// module documentation).
pub struct Judge<'a> {
    git: &'a MemoryGit,
    recorder: &'a Recorder,
    requests: &'a Mutex<Vec<String>>,
    fix_diffs: &'a Mutex<Vec<FixDiff>>,
}

impl Judge<'_> {
    fn tree(&self, commit: &CommitSha) -> Result<Tree, JobFailure> {
        let checkout = self
            .git
            .fetch_base(&RepoUrl::new(String::from(REPO)), commit)
            .map_err(|e| JobFailure::new(&e.to_string(), "git", 0))?;
        let packed = self
            .git
            .snapshot(&checkout)
            .map_err(|e| JobFailure::new(&e.to_string(), "git", 0))?;
        unpack_tree(&packed).map_err(|e| JobFailure::new(&e, "git", 0))
    }

    fn test_file(test: &[u8]) -> Result<(Vec<u8>, Vec<u8>), JobFailure> {
        match diff_changes(test).as_deref() {
            Some([(path, Some(content))]) if !content.starts_with(LINK.as_bytes()) => {
                Ok((path.clone(), content.clone()))
            }
            _ => Err(refused("the test is not one new file")),
        }
    }

    fn note(&self, call: &str, commit: &CommitSha, test: &[u8]) {
        let path = Judge::test_file(test)
            .map(|(p, _)| String::from_utf8_lossy(&p).into_owned())
            .unwrap_or_default();
        lock(self.requests).push(format!("{call} {} {path}", commit.as_str()));
    }
}

impl Verifier for Judge<'_> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.note("check_reproduction", base, test);
        self.recorder.job(BenchCall::CheckReproduction, || {
            let tree = self.tree(base)?;
            let (path, content) = Judge::test_file(test)?;
            let at = TreePath::parse(&path).map_err(|_| refused("the test path"))?;
            if tree.contains_key(&at) {
                return Err(refused("the test is not a new file"));
            }
            Ok(status_on(&tree, &content))
        })
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.recorder.job(BenchCall::VerifyCitations, || {
            let tree = self.tree(base)?;
            Ok(citations
                .iter()
                .map(|c| {
                    let file = TreePath::parse(c.path.as_bytes())
                        .ok()
                        .and_then(|p| tree.get(&p).cloned());
                    let line = file.as_ref().and_then(|f| {
                        let text = String::from_utf8_lossy(f).into_owned();
                        let index = usize::try_from(c.line).ok()?.checked_sub(1)?;
                        text.lines().nth(index).map(String::from)
                    });
                    match line {
                        _ if c.sha != *base => CitationStatus::Unverifiable,
                        None => CitationStatus::Unverifiable,
                        Some(line) if line.trim() == c.quote.trim() => CitationStatus::Verified,
                        Some(_) => CitationStatus::Mismatch,
                    }
                })
                .collect())
        })
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.note("verify_fix", base, test);
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        lock(self.fix_diffs).push(
            diff_changes(diff)
                .unwrap_or_default()
                .iter()
                .map(|(p, c)| (lossy(p), c.as_deref().map(lossy)))
                .collect(),
        );
        self.recorder.job(BenchCall::VerifyFix, || {
            let mut tree = self.tree(base)?;
            let (test_path, content) = Judge::test_file(test)?;
            let changes = diff_changes(diff).ok_or_else(|| refused("the fix is no diff"))?;
            if !changes.iter().any(|(p, _)| *p != test_path) {
                return Err(refused("the fix changes nothing beside the test"));
            }
            for (path, after) in changes {
                let at = TreePath::parse(&path).map_err(|_| refused("a fix path"))?;
                match after {
                    Some(bytes) => tree.insert(at, bytes),
                    None => tree.remove(&at),
                };
            }
            let checks = FixChecks {
                reproduction_test: status_on(&tree, &content),
                ..passing()
            };
            Ok(if holds_test(diff, test) {
                checks
            } else {
                without_the_test(checks)
            })
        })
    }
}

/// The corpus's agent: fixed answers, every request recorded.
struct BenchAgent<'a> {
    answers: Answers,
    rebase: bool,
    recorder: &'a Recorder,
    requests: &'a Mutex<Vec<String>>,
}

impl BenchAgent<'_> {
    fn note(&self, request: String) {
        lock(self.requests).push(request);
    }
}

impl Agent for BenchAgent<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.note(format!("{request:?}"));
        self.recorder.job(BenchCall::Triage, || {
            let verdict = if self.answers.questions.is_empty() {
                TriageVerdict::Ready
            } else {
                TriageVerdict::NeedsInformation {
                    questions: self.answers.questions.clone(),
                }
            };
            Ok(TriageReport {
                verdict,
                cost_micro_usd: AGENT_COST,
                transcript: transcript("triage"),
            })
        })
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.note(format!("{request:?}"));
        self.recorder.job(BenchCall::WriteReproduction, || {
            Ok(Written {
                content: self.answers.test.clone(),
                cost_micro_usd: AGENT_COST,
                transcript: transcript("reproduction"),
            })
        })
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        self.note(format!("{request:?}"));
        self.recorder.job(BenchCall::AnalyzeRootCause, || {
            let mut citations = self.answers.citations.clone();
            if self.rebase {
                for c in &mut citations {
                    c.sha = request.base.clone();
                }
            }
            Ok(RootCauseReport {
                analysis: self.answers.analysis.clone(),
                citations,
                cost_micro_usd: AGENT_COST,
                transcript: transcript("root-cause"),
            })
        })
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.note(format!("{request:?}"));
        self.recorder.job(BenchCall::WriteFix, || {
            Ok(Written {
                content: self.answers.fix.clone(),
                cost_micro_usd: AGENT_COST,
                transcript: transcript("fix"),
            })
        })
    }
}

/// The bench rig's forge: answers every call, in memory.
struct BenchForge<'a> {
    recorder: &'a Recorder,
    scopes: &'a Mutex<Vec<Vec<BaselineScope>>>,
}

impl Forge for BenchForge<'_> {
    fn post_questions(
        &self,
        _ticket: &Ticket,
        _questions: &[String],
    ) -> Result<ForgeRef, JobFailure> {
        self.recorder.job(BenchCall::PostQuestions, || {
            ForgeRef::parse("questions-1").ok_or_else(|| JobFailure::new("ref", "ref", 0))
        })
    }

    fn open_pull_request(&self, request: &PullRequest) -> Result<ForgeRef, JobFailure> {
        lock(self.scopes).push(request.baseline_scope.clone());
        self.recorder.job(BenchCall::OpenPullRequest, || {
            ForgeRef::parse("pull-1").ok_or_else(|| JobFailure::new("ref", "ref", 0))
        })
    }

    /// `DebugTicket` never asks it; the rig's branch holds every commit.
    fn contains_base(&self, _base: &CommitSha) -> Result<bool, JobFailure> {
        Ok(true)
    }
}

struct Rigs<'a> {
    git: &'a MemoryGit,
    recorder: &'a Recorder,
    measured: Measured,
    agent_requests: &'a Mutex<Vec<String>>,
    verifier_requests: &'a Mutex<Vec<String>>,
    fix_diffs: &'a Mutex<Vec<FixDiff>>,
    scopes: &'a Mutex<Vec<Vec<BaselineScope>>>,
    opened: Mutex<Vec<(String, Option<String>)>>,
    closed: Mutex<usize>,
}

struct Rig<'r, 'a> {
    rigs: &'r Rigs<'a>,
    judge: Judge<'a>,
    agent: BenchAgent<'a>,
    forge: BenchForge<'a>,
}

impl CaseRig for Rig<'_, '_> {
    fn verifier(&self) -> &dyn Verifier {
        &self.judge
    }
    fn agent(&self) -> &dyn Agent {
        &self.agent
    }
    fn forge(&self) -> &dyn Forge {
        &self.forge
    }
    fn suites(&self) -> &[SuiteInfo] {
        &self.rigs.measured.suites
    }
    /// The measured agent's (its answers are rebased on the request's
    /// base; a control's are not), or a control's, none unless a test
    /// sets them.
    fn reported_models(&self) -> Vec<String> {
        if self.agent.rebase {
            self.rigs.measured.models.clone()
        } else {
            self.rigs.measured.control_models.clone()
        }
    }
    fn close(self: Box<Self>) {
        let _ = self.rigs.recorder.record(BenchCall::RigClose);
        *lock(&self.rigs.closed) += 1;
    }
}

impl CaseRigs for Rigs<'_> {
    fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
        match self.recorder.record(BenchCall::RigCheck) {
            Some(BenchFaultKind::Rig(origin)) => Err(RigFailure {
                detail: String::from(FAULT),
                origin,
            }),
            _ => Ok(()),
        }
    }

    /// The builds run before recording starts and `RunBench` never calls
    /// it, so it judges nothing: the scenarios' cases are sound.
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn Git,
        _base: &CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), JobFailure> {
        Ok(())
    }

    fn open(
        &self,
        view: &CaseView,
        base: &CommitSha,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        if let Some(BenchFaultKind::Rig(origin)) = self.recorder.record(BenchCall::RigOpen) {
            return Err(RigFailure {
                detail: String::from(FAULT),
                origin,
            });
        }
        lock(&self.opened).push((
            String::from(view.visible().id().as_str()),
            control.as_ref().map(|c| format!("{c:?}")),
        ));
        let (answers, rebase) = match control {
            Some(c) => (
                Answers {
                    questions: c.questions().to_vec(),
                    test: c.test().to_vec(),
                    analysis: c.analysis().to_vec(),
                    citations: c.citations().to_vec(),
                    fix: c.fix().to_vec(),
                },
                false,
            ),
            None => (self.measured.answers(base), true),
        };
        Ok(Box::new(Rig {
            rigs: self,
            judge: Judge {
                git: self.git,
                recorder: self.recorder,
                requests: self.verifier_requests,
                fix_diffs: self.fix_diffs,
            },
            agent: BenchAgent {
                answers,
                rebase,
                recorder: self.recorder,
                requests: self.agent_requests,
            },
            forge: BenchForge {
                recorder: self.recorder,
                scopes: self.scopes,
            },
        }))
    }
}

struct RecordingStore<'a> {
    inner: MemoryEventStore,
    recorder: &'a Recorder,
}

impl EventStore for RecordingStore<'_> {
    fn create(&self, id: &RunId, start: &RunStart) -> Result<(), StoreError> {
        match self.recorder.record(BenchCall::Create) {
            Some(BenchFaultKind::Store(e)) => Err(e),
            _ => self.inner.create(id, start),
        }
    }
    fn append(&self, id: &RunId, event: &RunEvent) -> Result<(), StoreError> {
        match self.recorder.record(BenchCall::Append) {
            Some(BenchFaultKind::Store(e)) => Err(e),
            _ => self.inner.append(id, event),
        }
    }
    fn load(&self, id: &RunId) -> Result<RunLog, StoreError> {
        match self.recorder.record(BenchCall::Load) {
            Some(BenchFaultKind::Store(e)) => Err(e),
            _ => self.inner.load(id),
        }
    }
}

struct RecordingEvidence<'a> {
    inner: MemoryEvidence,
    recorder: &'a Recorder,
}

impl Evidence for RecordingEvidence<'_> {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        match self.recorder.record(BenchCall::Put) {
            Some(BenchFaultKind::Evidence(e)) => Err(e),
            _ => self.inner.put(content),
        }
    }
    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        match self.recorder.record(BenchCall::Get) {
            Some(BenchFaultKind::Evidence(e)) => Err(e),
            _ => self.inner.get(reference),
        }
    }
}

struct RecordingClock<'a> {
    inner: StepClock,
    recorder: &'a Recorder,
    last: Mutex<Option<u64>>,
}

impl Clock for RecordingClock<'_> {
    fn now_ms(&self) -> u64 {
        let reading = self.inner.now_ms();
        let mut last = lock(&self.last);
        let now = match (self.recorder.record(BenchCall::Now), *last) {
            (Some(BenchFaultKind::Backwards), Some(previous)) => previous.saturating_sub(1),
            _ => reading,
        };
        *last = Some(now);
        now
    }
}

struct RecordingIds<'a> {
    inner: SequentialIds,
    recorder: &'a Recorder,
}

impl Ids for RecordingIds<'_> {
    fn run_id(&self) -> RunId {
        let _ = self.recorder.record(BenchCall::RunIdCall);
        self.inner.run_id()
    }
}

/// The budget of every round: ample for the corpus's runs.
pub const BUDGET: Budget = Budget {
    cost_micro_usd: 1_000_000,
    duration_ms: 10_000_000,
};

fn date(text: &str) -> Date {
    Date::parse(text).unwrap_or_else(|e| panic!("date {text:?}: {e:?}"))
}

/// Plays one scenario on fresh adapters.
pub fn play(scenario: &BenchScenario) -> BenchPlayed {
    let recorder = Recorder {
        faults: scenario.faults.clone(),
        ..Recorder::default()
    };
    let store = MemoryCases::new();
    for (name, case) in &scenario.cases {
        store.put(name, case.clone());
    }
    let cases = RecordingCases {
        inner: store,
        recorder: &recorder,
        tamper: Mutex::new(None),
    };
    let git = RecordingGit {
        inner: MemoryGit::new(repository()),
        recorder: &recorder,
    };
    let agent_requests = Mutex::new(Vec::new());
    let verifier_requests = Mutex::new(Vec::new());
    let fix_diffs = Mutex::new(Vec::new());
    let scopes = Mutex::new(Vec::new());
    let rigs = Rigs {
        git: &git.inner,
        recorder: &recorder,
        measured: scenario.measured.clone(),
        agent_requests: &agent_requests,
        verifier_requests: &verifier_requests,
        fix_diffs: &fix_diffs,
        scopes: &scopes,
        opened: Mutex::new(Vec::new()),
        closed: Mutex::new(0),
    };
    let clock = RecordingClock {
        inner: StepClock::new(1_000, 10),
        recorder: &recorder,
        last: Mutex::new(None),
    };
    let builder = BuildCase {
        cases: &cases,
        git: &git,
        rigs: &rigs,
        clock: &clock,
    };
    for id in &scenario.build {
        let built = builder.run(&case_id(id));
        assert!(built.is_ok(), "{}: build {id}: {built:?}", scenario.name);
    }
    if let Some(name) = &scenario.edit_after_build {
        let edited = cases.inner.update(name, |case| {
            case.text.title.push_str(" (edited)");
        });
        assert!(edited, "{}: edit {name}", scenario.name);
    }
    let events = RecordingStore {
        inner: MemoryEventStore::new(),
        recorder: &recorder,
    };
    let evidence = RecordingEvidence {
        inner: MemoryEvidence::new(),
        recorder: &recorder,
    };
    let ids = RecordingIds {
        inner: SequentialIds::new(),
        recorder: &recorder,
    };
    let bench = RunBench {
        cases: &cases,
        git: &git,
        rigs: &rigs,
        events: &events,
        evidence: &evidence,
        clock: &clock,
        ids: &ids,
    };
    let mut calibration = None;
    let mut play_round = |k: usize, spec: &RoundSpec| {
        let round = Round {
            label: format!("round-{k}"),
            agent: spec.agent,
            model: String::from(MODEL),
            cutoff: spec.cutoff.as_deref().map(date),
            budget: BUDGET,
            patch_limits: spec.limits,
            calibration: if spec.calibrated {
                calibration.clone()
            } else {
                None
            },
        };
        let result = bench.run(&round);
        if let Ok(report) = &result
            && spec.agent == RoundAgent::Oracle
        {
            calibration = report.calibration();
        }
        result
    };
    for (k, spec) in scenario.setup.iter().enumerate() {
        let result = play_round(k, spec);
        assert!(
            result.is_ok(),
            "{}: setup round {k}: {result:?}",
            scenario.name
        );
    }
    for (name, case) in &scenario.late {
        cases.inner.put(name, case.clone());
        let built = builder.run(&case_id(name));
        assert!(built.is_ok(), "{}: build {name}: {built:?}", scenario.name);
    }
    for (name, probe) in &scenario.written {
        let id = case_id(name);
        let stamp = cases.inner.read(&id).map(|c| c.stamp);
        let written = stamp.and_then(|s| cases.inner.write_probe(&id, &s, probe));
        assert!(
            written.is_ok(),
            "{}: probe {name}: {written:?}",
            scenario.name
        );
    }
    *lock(&cases.tamper) = scenario.tamper;
    lock(&agent_requests).clear();
    lock(&verifier_requests).clear();
    lock(&fix_diffs).clear();
    lock(&scopes).clear();
    lock(&rigs.opened).clear();
    *lock(&rigs.closed) = 0;
    *lock(&recorder.active) = true;
    let setup_logs = events.inner.logs().len();
    let mut results = Vec::new();
    for (k, spec) in scenario.rounds.iter().enumerate() {
        results.push(play_round(scenario.setup.len() + k, spec));
    }
    let calls = lock(&recorder.calls).clone();
    let opened = lock(&rigs.opened).clone();
    let closed = *lock(&rigs.closed);
    BenchPlayed {
        results,
        calls,
        opened,
        closed,
        agent_requests: lock(&agent_requests).clone(),
        verifier_requests: lock(&verifier_requests).clone(),
        fix_diffs: lock(&fix_diffs).clone(),
        scopes: lock(&scopes).clone(),
        logs: events.inner.logs().into_iter().skip(setup_logs).collect(),
    }
}

/// For each scenario, in order: `bench-app-scenario <name>`, then for a
/// hand-written one the pretty `Debug` of [`play`]'s result and for a
/// fault-matrix one its calls, rigs and results only; then
/// `display <k>: <error>` for every round `k` that returned an error and
/// `aggregate <k>` with the render of every round that returned a report.
pub fn render(scenarios: &[BenchScenario]) -> String {
    let mut out = render_errors();
    for scenario in scenarios {
        let played = play(scenario);
        // Writing to a String cannot fail.
        let _ = writeln!(out, "bench-app-scenario {}", scenario.name);
        if scenario.base.is_none() {
            let _ = writeln!(out, "{played:#?}");
        } else {
            let _ = writeln!(
                out,
                "calls {} opened {} closed {}",
                played.calls.len(),
                played.opened.len(),
                played.closed
            );
            for result in &played.results {
                match result {
                    Ok(report) => {
                        let _ = writeln!(out, "{:?}", report.cases());
                    }
                    Err(error) => {
                        let _ = writeln!(out, "{error:?}");
                    }
                }
            }
        }
        for (k, result) in played.results.iter().enumerate() {
            match result {
                Ok(report) => {
                    let _ = write!(out, "aggregate {k}\n{}", report.aggregate().render());
                }
                Err(error) => {
                    let _ = writeln!(out, "display {k}: {error}");
                }
            }
        }
    }
    out
}

/// A scenario over the real and the injected case, both built, with the
/// good measured agent and no round yet.
pub fn scenario(name: &str) -> BenchScenario {
    BenchScenario {
        name: String::from(name),
        cases: vec![
            (String::from(REAL), real_case()),
            (String::from(INJECTED), injected_case()),
        ],
        build: vec![String::from(REAL), String::from(INJECTED)],
        setup: Vec::new(),
        late: Vec::new(),
        rounds: Vec::new(),
        measured: Measured::good(),
        faults: Vec::new(),
        base: None,
        tamper: None,
        edit_after_build: None,
        written: Vec::new(),
    }
}

/// A measured round after an oracle round whose calibration it takes.
pub fn measured(name: &str) -> BenchScenario {
    let mut s = scenario(name);
    s.setup = vec![RoundSpec::of(RoundAgent::Oracle)];
    s.rounds = vec![RoundSpec::of(RoundAgent::Measured)];
    s
}

/// The hand-written scenarios, in a fixed order.
pub fn hand_written() -> Vec<BenchScenario> {
    let mut controls = scenario("controls");
    controls.rounds = vec![
        RoundSpec::of(RoundAgent::Oracle),
        RoundSpec::of(RoundAgent::Decoy),
        RoundSpec::of(RoundAgent::Questions),
    ];
    let mut oracle = scenario("oracle-round");
    oracle.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    let mut decoy = scenario("decoy-round");
    decoy.rounds = vec![RoundSpec::of(RoundAgent::Decoy)];
    let mut questions = scenario("questions-round");
    questions.rounds = vec![RoundSpec::of(RoundAgent::Questions)];
    let mut unbuilt = measured("not-built-and-stale");
    unbuilt.build = vec![String::from(REAL), String::from(INJECTED)];
    unbuilt
        .cases
        .push((String::from("case-0003"), real_case_as("case-0003")));
    unbuilt.edit_after_build = Some(String::from(INJECTED));
    let mut uncalibrated = scenario("uncalibrated");
    uncalibrated.rounds = vec![RoundSpec {
        calibrated: false,
        ..RoundSpec::of(RoundAgent::Measured)
    }];
    let mut leak = measured("leak-at-read");
    leak.tamper = Some(Tamper::LeakyBody);
    leak.setup = Vec::new();
    leak.rounds = vec![RoundSpec::of(RoundAgent::Oracle)];
    // The measured agent's own test at the oracle's path: its fix holds
    // that test there, the oracle replaces it and the fix is scored.
    let mut collision = measured("oracle-path-collision");
    collision.measured.test = (String::from(ORACLE_PATH), String::from(AGENT_TEST));
    let mut void = measured("void-and-retried");
    void.faults = vec![
        BenchFault {
            call: BenchCall::RigOpen,
            occurrence: 1,
            kind: BenchFaultKind::Rig(FaultOrigin::Host),
        },
        BenchFault {
            call: BenchCall::RigOpen,
            occurrence: 3,
            kind: BenchFaultKind::Rig(FaultOrigin::Host),
        },
    ];
    vec![
        oracle,
        decoy,
        questions,
        controls,
        measured("measured-round"),
        unbuilt,
        uncalibrated,
        leak,
        collision,
        void,
    ]
}

/// The real case stored under another id.
pub fn real_case_as(id: &str) -> MemoryCase {
    let mut case = real_case();
    case.text.id = String::from(id);
    case
}

/// The hand-written scenario whose one recorded round is `agent`'s, which
/// the fault matrix varies for it.
pub fn fault_base(agent: RoundAgent) -> &'static str {
    match agent {
        RoundAgent::Oracle => "oracle-round",
        RoundAgent::Decoy => "decoy-round",
        RoundAgent::Questions => "questions-round",
        RoundAgent::Measured => "measured-round",
    }
}

/// The hand-written scenarios the fault matrix varies: one per round
/// agent, in the order of `RoundAgent::ALL`.
pub fn fault_bases() -> Vec<&'static str> {
    RoundAgent::ALL.iter().map(|a| fault_base(*a)).collect()
}

/// One scenario per way each recorded call of the [`fault_bases`] can
/// fail.
pub fn fault_scenarios() -> Vec<BenchScenario> {
    let bases = fault_bases();
    let mut out = Vec::new();
    for base in hand_written()
        .into_iter()
        .filter(|s| bases.contains(&s.name.as_str()))
    {
        let calls = play(&base).calls;
        let mut seen: Vec<BenchCall> = Vec::new();
        for call in calls {
            seen.push(call);
            let occurrence = seen.iter().filter(|c| **c == call).count();
            for kind in call.fault_kinds() {
                let mut s = base.clone();
                s.name =
                    format!("{}-{call:?}-{occurrence}-{}", base.name, kind.name()).to_lowercase();
                s.base = Some(base.name.clone());
                s.faults = vec![BenchFault {
                    call,
                    occurrence,
                    kind,
                }];
                out.push(s);
            }
        }
    }
    out
}

/// Every scenario: the hand-written ones, then the fault matrix.
pub fn scenarios() -> Vec<BenchScenario> {
    let mut all = hand_written();
    all.extend(fault_scenarios());
    all
}

/// Every `RunBenchError` variant, each listed by the one before it in an
/// exhaustive match, so a new variant does not compile until it is in the
/// chain. Its values stand for hidden ones: [`FAULT`] for a detail.
pub fn every_run_bench_error() -> Vec<RunBenchError> {
    use boneli_app::{BenchGitCall, DebugTicketError, Withheld};
    use boneli_domain::{Canaries, findings, leakage};
    let case = case_id(REAL);
    let refusal = {
        let hidden = boneli_domain::Hidden::new(
            boneli_domain::CaseSet::B,
            boneli_domain::Category::Code,
            boneli_domain::CaseKind::Injected,
            ORACLE_PATH,
            Vec::new(),
            vec![String::from("widget cart service")],
            Vec::new(),
            Vec::new(),
        )
        .unwrap_or_else(|e| panic!("hidden: {e:?}"));
        let empty = Patch {
            changes: Vec::new(),
            base_links: Vec::new(),
        };
        let canaries = Canaries::new(&hidden, &empty, Some(&empty), &empty)
            .unwrap_or_else(|e| panic!("canaries: {e:?}"));
        let visible = boneli_domain::Visible::new(
            case.clone(),
            boneli_domain::TicketSource::GitHub,
            String::from("The widget cart service fails"),
            String::new(),
            boneli_domain::CommitText {
                name: String::from("A"),
                email: String::from("a@cases.test"),
                message: String::from("m"),
            },
        )
        .unwrap_or_else(|e| panic!("visible: {e:?}"));
        match leakage(&findings(&visible.text(), &canaries), &[]) {
            Err(refusal) => refusal,
            Ok(()) => panic!("the listed text is a finding"),
        }
    };
    let mut all = Vec::new();
    let mut next = Some(RunBenchError::Cases(CasesError::Stale(case.clone())));
    while let Some(error) = next {
        next = match &error {
            RunBenchError::Cases(_) => Some(RunBenchError::Leak {
                case: case.clone(),
                refusal: Withheld::new(refusal.clone()),
            }),
            RunBenchError::Leak { .. } => Some(RunBenchError::Git {
                case: case.clone(),
                call: BenchGitCall::PlaceOracle,
                error: Withheld::new(GitError::Failed {
                    detail: String::from(ORACLE_PATH),
                }),
            }),
            RunBenchError::Git { .. } => Some(RunBenchError::Unreadable {
                case: case.clone(),
                call: BenchGitCall::PatchFix,
            }),
            RunBenchError::Unreadable { .. } => Some(RunBenchError::Truth {
                case: case.clone(),
                span: 1,
            }),
            RunBenchError::Truth { .. } => Some(RunBenchError::NotBuilt(case.clone())),
            RunBenchError::NotBuilt(_) => Some(RunBenchError::Run {
                case: case.clone(),
                error: DebugTicketError::Store(StoreError::Unavailable {
                    detail: String::from(FAULT),
                }),
            }),
            RunBenchError::Run { .. } => Some(RunBenchError::UnreportedModel(case.clone())),
            RunBenchError::UnreportedModel(_) => None,
        };
        all.push(error);
    }
    all
}

/// `display: <error>` and `debug: <error>` for every
/// [`every_run_bench_error`], with each `CasesError` variant as the
/// first.
pub fn render_errors() -> String {
    let mut errors: Vec<RunBenchError> = every_cases_error()
        .into_iter()
        .map(RunBenchError::Cases)
        .collect();
    errors.extend(every_run_bench_error().into_iter().skip(1));
    let mut out = String::from("bench-app-errors\n");
    for error in errors {
        // Writing to a String cannot fail.
        let _ = writeln!(
            out,
            "display: {error}\ndebug: {error:?}\nside: {:?}",
            error.side()
        );
    }
    out
}

/// `case` built by `BuildCase`, read back, with the case repository it
/// was built into: for the control answers' own tests.
pub fn built(case: MemoryCase) -> (MemoryGit, Case) {
    let recorder = Recorder::default();
    let store = MemoryCases::new();
    let id = case.text.id.clone();
    store.put(&id, case);
    let cases = RecordingCases {
        inner: store,
        recorder: &recorder,
        tamper: Mutex::new(None),
    };
    let git = RecordingGit {
        inner: MemoryGit::new(repository()),
        recorder: &recorder,
    };
    let requests = Mutex::new(Vec::new());
    let fix_diffs = Mutex::new(Vec::new());
    let scopes = Mutex::new(Vec::new());
    let rigs = Rigs {
        git: &git.inner,
        recorder: &recorder,
        measured: Measured::good(),
        agent_requests: &requests,
        verifier_requests: &requests,
        fix_diffs: &fix_diffs,
        scopes: &scopes,
        opened: Mutex::new(Vec::new()),
        closed: Mutex::new(0),
    };
    let clock = StepClock::new(1_000, 10);
    let builder = BuildCase {
        cases: &cases,
        git: &git,
        rigs: &rigs,
        clock: &clock,
    };
    let result = builder.run(&case_id(&id));
    assert!(result.is_ok(), "build {id}: {result:?}");
    let case = cases
        .read(&case_id(&id))
        .unwrap_or_else(|e| panic!("read {id}: {e}"));
    (git.inner, case)
}
