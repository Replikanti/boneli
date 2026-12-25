//! The `BuildCase` corpus (ADR-100, D6; ADR-004, D7): invented cases built
//! on the in-memory adapters, each hand-written scenario and, for every
//! port call the bases in [`FAULT_BASES`] make, one scenario per way that
//! call can fail. [`render`] prints every played scenario, which the
//! replay gate compares across processes.
//!
//! The rig the root would build is [`Rigs`]: the scripted verifier behind
//! a recorder, and an agent and a forge that are recorded when asked for
//! and, with `panicking`, panic instead (`build_case_asks_no_agent_or_forge`).
//! Every case here is invented; none is a real benchmark case.

use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use boneli_app::{
    Agent, BranchName, BuildCase, BuildCaseError, BuildOutcome, Built, Case, CaseRefusal, CaseRig,
    CaseRigs, CaseText, CaseView, Cases, CasesError, CheckoutId, Clock, CommitInfo, ControlAnswers,
    FaultOrigin, Forge, Git, GitCall, GitError, JobFailure, OracleShape, Part, RelativePath,
    RepoUrl, RigCall, RigFailure, SourceStamp, SuiteInfo, TreePath, TruthProblem, TruthText,
    Verifier, VerifierCall, Withheld, branch_names,
};
use boneli_domain::{
    CaseId, Citation, CitationStatus, CommitSha, FixChecks, GateFailure, LeakRefusal, Patch,
    TestStatus, UnreadablePath,
};
use boneli_memory::{
    AgentScript, GitCommit, MemoryAgent, MemoryCase, MemoryCases, MemoryForge, MemoryGit,
    MemoryVerifier, Response, StepClock, Tree, VerifierRequest, VerifierScript, pack_diff,
};

use crate::app::{FAULT, every_git_error};

/// The case repository of every scenario: its `owner/name` is
/// `acme/widgets`.
pub const REPO: &str = "memory://cases/acme/widgets";

/// The source commit of the real case: the tree with the bug.
pub const REAL_SOURCE: &str = "1111111111111111111111111111111111111111";

/// The source commit of the injected case: the tree without the bug.
pub const INJECTED_SOURCE: &str = "2222222222222222222222222222222222222222";

/// The real case's fix commit.
pub const FIX_COMMIT: &str = "3333333333333333333333333333333333333333";

/// The real case.
pub const REAL: &str = "case-0001";

/// The injected case.
pub const INJECTED: &str = "case-0002";

/// The sum module with the bug: line 4 runs one past the end.
pub const BUGGY: &str = "// Adds up a list of prices.\n\
export function sum(items) {\n\
  let total = 0;\n\
  for (let i = 0; i <= items.length; i++) {\n\
    total += items[i];\n\
  }\n\
  return total;\n\
}\n";

/// The sum module without it.
pub const CORRECT: &str = "// Adds up a list of prices.\n\
export function sum(items) {\n\
  let total = 0;\n\
  for (let i = 0; i < items.length; i++) {\n\
    total += items[i];\n\
  }\n\
  return total;\n\
}\n";

/// The oracle's bytes.
pub const ORACLE: &str = "import { sum } from \"../lib/sum.js\";\n\
expect(sum([2, 3])).toBe(5);\n";

/// The oracle's path.
pub const ORACLE_PATH: &str = "test/sum.test.js";

/// Every port call `BuildCase` can make, and the rig's agent and forge,
/// which it must never ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseCall {
    /// `Cases::read`.
    Read,
    /// `Cases::write_built`.
    WriteBuilt,
    /// `CaseRigs::check`.
    RigCheck,
    /// `CaseRigs::check_inputs`.
    CheckInputs,
    /// `CaseRigs::open`.
    RigOpen,
    /// `CaseRig::close`.
    RigClose,
    /// `CaseRig::agent`.
    RigAgent,
    /// `CaseRig::forge`.
    RigForge,
    /// `Verifier::check_reproduction`.
    CheckReproduction,
    /// `Verifier::verify_citations`.
    VerifyCitations,
    /// `Verifier::verify_fix`.
    VerifyFix,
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
}

/// Every `CasesError` variant, each listed by the one before it in an
/// exhaustive match, so a new variant does not compile until it is in the
/// chain.
pub fn every_cases_error() -> Vec<CasesError> {
    let id = case_id(REAL);
    let mut all = Vec::new();
    let mut next = Some(CasesError::UnknownId(id.clone()));
    while let Some(error) = next {
        next = match &error {
            CasesError::UnknownId(_) => Some(CasesError::Invalid {
                case: String::from(REAL),
                key: String::from("ticket.title"),
                detail: String::from(FAULT),
            }),
            CasesError::Invalid { .. } => Some(CasesError::Stale(id.clone())),
            CasesError::Stale(_) => Some(CasesError::AlreadyBuilt(id.clone())),
            CasesError::AlreadyBuilt(_) => Some(CasesError::NotBuilt(id.clone())),
            CasesError::NotBuilt(_) => Some(CasesError::AlreadyProbed(id.clone())),
            CasesError::AlreadyProbed(_) => Some(CasesError::Storage {
                case: String::from(REAL),
                key: String::from("built.toml"),
                detail: String::from(FAULT),
            }),
            CasesError::Storage { .. } => None,
        };
        all.push(error);
    }
    all
}

/// How an injected fault fails a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseFaultKind {
    /// A `Cases` call returns this error.
    Cases(CasesError),
    /// A git call returns this error.
    Git(GitError),
    /// A rig call fails with this origin.
    Rig(FaultOrigin),
    /// A verifier call fails with [`injected_failure`] of this origin:
    /// `Workload` is a rule of the gate refusing the case's inputs before
    /// any pod, as `ReplicaVerifier` marks one.
    Fails(Option<FaultOrigin>),
    /// The clock reads 1 ms below its previous reading.
    Backwards,
}

impl CaseFaultKind {
    /// The kind's name in scenario names.
    pub fn name(&self) -> String {
        let debug = match self {
            CaseFaultKind::Cases(e) => format!("cases-{e:?}"),
            CaseFaultKind::Git(e) => format!("git-{e:?}"),
            CaseFaultKind::Rig(origin) => format!("rig-{origin:?}"),
            CaseFaultKind::Fails(None) => String::from("fails"),
            CaseFaultKind::Fails(Some(origin)) => format!("fails-{origin:?}"),
            CaseFaultKind::Backwards => String::from("backwards"),
        };
        debug
            .split([' ', '{', '('])
            .next()
            .unwrap_or_default()
            .to_lowercase()
    }
}

impl CaseCall {
    /// Every way this call can fail.
    pub fn fault_kinds(self) -> Vec<CaseFaultKind> {
        match self {
            CaseCall::Read | CaseCall::WriteBuilt => every_cases_error()
                .into_iter()
                .map(CaseFaultKind::Cases)
                .collect(),
            CaseCall::RigCheck | CaseCall::RigOpen => vec![
                CaseFaultKind::Rig(FaultOrigin::Host),
                CaseFaultKind::Rig(FaultOrigin::Workload),
            ],
            CaseCall::CheckInputs
            | CaseCall::CheckReproduction
            | CaseCall::VerifyCitations
            | CaseCall::VerifyFix => vec![
                CaseFaultKind::Fails(None),
                CaseFaultKind::Fails(Some(FaultOrigin::Workload)),
                CaseFaultKind::Fails(Some(FaultOrigin::Host)),
            ],
            CaseCall::FetchBase
            | CaseCall::GitRead
            | CaseCall::Files
            | CaseCall::WithFiles
            | CaseCall::Snapshot
            | CaseCall::Diff
            | CaseCall::ChangesBetween
            | CaseCall::Apply
            | CaseCall::PatchBetween
            | CaseCall::Push => every_git_error()
                .into_iter()
                .map(CaseFaultKind::Git)
                .collect(),
            CaseCall::Now => vec![CaseFaultKind::Backwards],
            CaseCall::RigClose | CaseCall::RigAgent | CaseCall::RigForge => Vec::new(),
        }
    }
}

/// One injected fault: the `occurrence`-th call (from 1, over the whole
/// scenario) of `call` fails as `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseFault {
    /// The call.
    pub call: CaseCall,
    /// Which of its calls.
    pub occurrence: usize,
    /// How it fails.
    pub kind: CaseFaultKind,
}

/// The failure an injected `Fails` fault returns, with `origin` where it
/// has one.
pub fn injected_failure(origin: Option<FaultOrigin>) -> JobFailure {
    let failure = JobFailure::new("injected failure", "exit status 70", 0);
    match origin {
        Some(origin) => failure.with_origin(origin),
        None => failure,
    }
}

/// One change of a diff: a path and its new content, `None` for a removal.
pub type DiffChange = (Vec<u8>, Option<Vec<u8>>);

/// The changes of a diff in the memory adapter's format: each path with
/// its new content, or `None` for a removal; `None` for bytes that are no
/// such diff.
pub fn diff_changes(diff: &[u8]) -> Option<Vec<DiffChange>> {
    fn field<'d>(rest: &mut &'d [u8]) -> Option<&'d [u8]> {
        let (len, after) = rest.split_first_chunk::<8>()?;
        let len = usize::try_from(u64::from_be_bytes(*len)).ok()?;
        let (value, after) = (after.get(..len)?, after.get(len..)?);
        *rest = after;
        Some(value)
    }
    let mut rest = diff;
    let mut changes = Vec::new();
    while !rest.is_empty() {
        let path = field(&mut rest)?.to_vec();
        let (tag, after) = rest.split_first()?;
        rest = after;
        let content = match tag {
            1 => Some(field(&mut rest)?.to_vec()),
            0 => None,
            _ => return None,
        };
        changes.push((path, content));
    }
    Some(changes)
}

/// Whether `diff` holds every change of `test` as it is: what
/// `ReplicaVerifier` requires of a fix before it passes
/// `reproduction_test_unchanged` and runs the test with the fix
/// (`boneli-verifier-replica`'s fix gate).
pub fn holds_test(diff: &[u8], test: &[u8]) -> bool {
    match (diff_changes(diff), diff_changes(test)) {
        (Some(diff), Some(test)) => !test.is_empty() && test.iter().all(|c| diff.contains(c)),
        _ => false,
    }
}

/// What `ReplicaVerifier` observes of a fix whose diff does not hold the
/// test: the test is not run with the fix, and it is not unchanged
/// (`boneli-verifier-replica`'s `fix_without_the_test_file`).
pub fn without_the_test(mut checks: FixChecks) -> FixChecks {
    checks.reproduction_test = TestStatus::Unknown;
    checks.reproduction_test_unchanged = boneli_domain::CheckStatus::Failed;
    checks
}

/// What the corpus's verifier answers for `diff` and `test`: the scripted
/// `checks` for a diff that holds the test, else [`without_the_test`].
pub fn judged(diff: &[u8], test: &[u8], checks: FixChecks) -> FixChecks {
    if holds_test(diff, test) {
        checks
    } else {
        without_the_test(checks)
    }
}

/// One named scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseScenario {
    /// Unique, `[a-z0-9-]+`.
    pub name: String,
    /// The stored cases, by name.
    pub cases: Vec<(String, MemoryCase)>,
    /// The commits the case repository holds.
    pub commits: Vec<GitCommit>,
    /// The verifier's answers.
    pub verifier: VerifierScript,
    /// The injected fault, if any.
    pub fault: Option<CaseFault>,
    /// For a fault-matrix scenario, the hand-written scenario it varies.
    pub base: Option<String>,
    /// The case ids built, in order, on the same adapters.
    pub runs: Vec<String>,
    /// Whether the rig's agent and forge panic when asked for.
    pub panicking: bool,
    /// When set, `Cases::read` gives this case for every id instead of the
    /// store's, and `write_built` keeps the record beside it: a case no
    /// adapter would hand over (both change files, say).
    pub stub: Option<Case>,
    /// Branches pushed from the real case's source before the first run,
    /// as an earlier run would have.
    pub existing: Vec<String>,
    /// The `n`-th `patch_between` (from 1) gives this instead.
    pub patch_override: Option<(usize, Result<Patch, UnreadablePath>)>,
    /// What the clock advances by per reading: 10 ms, or 0 for a clock
    /// that reads the same value twice.
    pub clock_step: u64,
}

/// A branch's tip and the tip's parents.
pub type Tip = (CommitSha, Vec<CommitSha>);

/// Everything a played scenario left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasePlayed {
    /// Each run's result, in order.
    pub results: Vec<Result<BuildOutcome, BuildCaseError>>,
    /// Every port call, with the index of the run it belonged to.
    pub calls: Vec<(usize, CaseCall)>,
    /// Every push that succeeded: the run, the branch and the commit text.
    pub pushes: Vec<(usize, String, CommitInfo)>,
    /// For each run's case, both branches as the repository shows them:
    /// tip and parents, or `None`.
    pub branches: Vec<(String, Option<Tip>)>,
    /// For each of those branches that exists, whether its tip holds a
    /// file at the case's oracle path ([`ORACLE_PATH`]).
    pub oracle_on: Vec<(String, bool)>,
    /// Each stored case read again after the last run: its build record.
    pub records: Vec<(String, Result<Option<Built>, CasesError>)>,
    /// The bases rigs were opened on, with their views' repositories.
    pub opened: Vec<(String, CommitSha)>,
    /// How many rigs were closed.
    pub closed: usize,
    /// The verifier's requests.
    pub verifier: Vec<VerifierRequest>,
}

#[derive(Debug, Default)]
struct Recorder {
    fault: Option<CaseFault>,
    run: Mutex<usize>,
    calls: Mutex<Vec<(usize, CaseCall)>>,
}

impl Recorder {
    fn record(&self, call: CaseCall) -> Option<CaseFaultKind> {
        let run = *self.run.lock().unwrap_or_else(PoisonError::into_inner);
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        calls.push((run, call));
        let occurrence = calls.iter().filter(|(_, c)| *c == call).count();
        self.fault
            .as_ref()
            .filter(|f| f.call == call && f.occurrence == occurrence)
            .map(|f| f.kind.clone())
    }
}

struct Recording<'a, P> {
    inner: P,
    recorder: &'a Recorder,
}

impl<P> Recording<'_, P> {
    fn git<T>(
        &self,
        call: CaseCall,
        run: impl FnOnce() -> Result<T, GitError>,
    ) -> Result<T, GitError> {
        match self.recorder.record(call) {
            Some(CaseFaultKind::Git(error)) => Err(error),
            _ => run(),
        }
    }

    fn cases<T>(
        &self,
        call: CaseCall,
        run: impl FnOnce() -> Result<T, CasesError>,
    ) -> Result<T, CasesError> {
        match self.recorder.record(call) {
            Some(CaseFaultKind::Cases(error)) => Err(error),
            _ => run(),
        }
    }

    fn job<T>(
        &self,
        call: CaseCall,
        run: impl FnOnce() -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let result = run();
        match self.recorder.record(call) {
            Some(CaseFaultKind::Fails(origin)) => Err(injected_failure(origin)),
            Some(_) => Err(injected_failure(None)),
            None => result,
        }
    }
}

/// The case set of a scenario: the memory adapter, or a stub case.
enum Store {
    Memory(MemoryCases),
    Stub(Box<Case>, Mutex<Option<Built>>),
}

impl Store {
    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        match self {
            Store::Memory(cases) => cases.read(id),
            Store::Stub(case, written) => {
                let mut case = (**case).clone();
                case.built = written
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                Ok(case)
            }
        }
    }
}

impl Cases for Recording<'_, Store> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        match &self.inner {
            Store::Memory(cases) => cases.ids(),
            Store::Stub(case, _) => Ok(vec![case.visible.id().clone()]),
        }
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.cases(CaseCall::Read, || self.inner.read(id))
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        self.cases(CaseCall::WriteBuilt, || match &self.inner {
            Store::Memory(cases) => cases.write_built(id, stamp, built),
            Store::Stub(_, written) => {
                *written.lock().unwrap_or_else(PoisonError::into_inner) = Some(built.clone());
                Ok(())
            }
        })
    }

    /// `BuildCases` writes no probe record: the call goes to the set
    /// unrecorded, and a stub holds no record to write.
    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &boneli_domain::Probe,
    ) -> Result<(), CasesError> {
        match &self.inner {
            Store::Memory(cases) => cases.write_probe(id, stamp, probe),
            Store::Stub(..) => Err(CasesError::NotBuilt(id.clone())),
        }
    }
}

/// The git adapter of a scenario, recording every push's commit text.
struct RecordingGit<'a> {
    inner: Recording<'a, MemoryGit>,
    pushes: Mutex<Vec<(usize, String, CommitInfo)>>,
    patch_override: Option<(usize, Result<Patch, UnreadablePath>)>,
    patches: Mutex<usize>,
}

impl Git for RecordingGit<'_> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        let g = &self.inner;
        g.git(CaseCall::FetchBase, || g.inner.fetch_base(repo, base))
    }
    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        let g = &self.inner;
        g.git(CaseCall::GitRead, || g.inner.read(checkout, path))
    }
    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        let g = &self.inner;
        g.git(CaseCall::Files, || g.inner.files(checkout))
    }
    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let g = &self.inner;
        g.git(CaseCall::WithFiles, || g.inner.with_files(checkout, files))
    }
    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        let g = &self.inner;
        g.git(CaseCall::Snapshot, || g.inner.snapshot(checkout))
    }
    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        let g = &self.inner;
        g.git(CaseCall::Diff, || g.inner.diff(checkout, workspace))
    }
    fn changes_between(
        &self,
        from: &[u8],
        to: &[u8],
    ) -> Result<boneli_app::WorkspaceChanges, GitError> {
        let g = &self.inner;
        g.git(CaseCall::ChangesBetween, || {
            g.inner.changes_between(from, to)
        })
    }
    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        let g = &self.inner;
        g.git(CaseCall::Apply, || g.inner.apply(checkout, diff))
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        let g = &self.inner;
        let n = {
            let mut patches = self.patches.lock().unwrap_or_else(PoisonError::into_inner);
            *patches += 1;
            *patches
        };
        g.git(CaseCall::PatchBetween, || match &self.patch_override {
            Some((at, patch)) if *at == n => {
                g.inner.patch_between(base, after).map(|_| patch.clone())
            }
            _ => g.inner.patch_between(base, after),
        })
    }
    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        let g = &self.inner;
        let result = g.git(CaseCall::Push, || g.inner.push(checkout, branch, commit));
        if result.is_ok() {
            let run = *g
                .recorder
                .run
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.pushes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((run, String::from(branch.as_str()), commit.clone()));
        }
        result
    }
}

impl Verifier for Recording<'_, MemoryVerifier> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.job(CaseCall::CheckReproduction, || {
            self.inner.check_reproduction(base, test)
        })
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.job(CaseCall::VerifyCitations, || {
            self.inner.verify_citations(base, citations)
        })
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        // The script answers for a fix that holds the test; one that
        // does not is judged as the real verifier judges it.
        self.job(CaseCall::VerifyFix, || {
            self.inner
                .verify_fix(base, diff, test)
                .map(|checks| judged(diff, test, checks))
        })
    }
}

/// The rigs of a scenario: one scripted verifier for every rig, an agent
/// and a forge with empty scripts.
pub struct Rigs<'a> {
    recorder: &'a Recorder,
    verifier: Recording<'a, MemoryVerifier>,
    agent: MemoryAgent,
    forge: MemoryForge,
    panicking: bool,
    opened: Mutex<Vec<(String, CommitSha)>>,
    closed: Mutex<usize>,
}

struct Rig<'r, 'a> {
    rigs: &'r Rigs<'a>,
}

impl CaseRig for Rig<'_, '_> {
    fn verifier(&self) -> &dyn Verifier {
        &self.rigs.verifier
    }

    fn agent(&self) -> &dyn Agent {
        let _ = self.rigs.recorder.record(CaseCall::RigAgent);
        assert!(
            !self.rigs.panicking,
            "BuildCase asked the rig for its agent"
        );
        &self.rigs.agent
    }

    fn forge(&self) -> &dyn Forge {
        let _ = self.rigs.recorder.record(CaseCall::RigForge);
        assert!(
            !self.rigs.panicking,
            "BuildCase asked the rig for its forge"
        );
        &self.rigs.forge
    }
    fn suites(&self) -> &[SuiteInfo] {
        &[]
    }

    /// `BuildCase` never asks it, and the scripted agent reports no usage.
    fn reported_models(&self) -> Vec<String> {
        Vec::new()
    }

    fn close(self: Box<Self>) {
        let _ = self.rigs.recorder.record(CaseCall::RigClose);
        *self
            .rigs
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
    }
}

fn rig_failure(origin: FaultOrigin) -> RigFailure {
    RigFailure {
        detail: String::from(FAULT),
        origin,
    }
}

impl CaseRigs for Rigs<'_> {
    fn check(&self, _view: &CaseView) -> Result<(), RigFailure> {
        match self.recorder.record(CaseCall::RigCheck) {
            Some(CaseFaultKind::Rig(origin)) => Err(rig_failure(origin)),
            _ => Ok(()),
        }
    }

    /// The verifier's pod-less rules on `B0`: the scenario's fault, else
    /// a pass (the scenarios' cases are sound by those rules).
    fn check_inputs(
        &self,
        _view: &CaseView,
        _git: &dyn Git,
        _base: &CheckoutId,
        _test: &[u8],
        _fix: &[u8],
    ) -> Result<(), JobFailure> {
        match self.recorder.record(CaseCall::CheckInputs) {
            Some(CaseFaultKind::Fails(origin)) => Err(injected_failure(origin)),
            Some(_) => Err(injected_failure(None)),
            None => Ok(()),
        }
    }

    fn open(
        &self,
        view: &CaseView,
        base: &CommitSha,
        _control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        if let Some(CaseFaultKind::Rig(origin)) = self.recorder.record(CaseCall::RigOpen) {
            return Err(rig_failure(origin));
        }
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((String::from(view.repo().as_str()), base.clone()));
        Ok(Box::new(Rig { rigs: self }))
    }
}

/// The scenario's clock; a `Backwards` fault reads 1 ms below the reading
/// before it.
struct RecordingClock<'a> {
    inner: StepClock,
    recorder: &'a Recorder,
    last: Mutex<Option<u64>>,
}

impl Clock for RecordingClock<'_> {
    fn now_ms(&self) -> u64 {
        let reading = self.inner.now_ms();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let now = match (self.recorder.record(CaseCall::Now), *last) {
            (Some(CaseFaultKind::Backwards), Some(previous)) => previous.saturating_sub(1),
            _ => reading,
        };
        *last = Some(now);
        now
    }
}

/// Plays one scenario on fresh adapters.
pub fn play(scenario: &CaseScenario) -> CasePlayed {
    let recorder = Recorder {
        fault: scenario.fault.clone(),
        ..Recorder::default()
    };
    let store = match &scenario.stub {
        Some(case) => Store::Stub(Box::new(case.clone()), Mutex::new(None)),
        None => {
            let store = MemoryCases::new();
            for (name, case) in &scenario.cases {
                store.put(name, case.clone());
            }
            Store::Memory(store)
        }
    };
    let cases = Recording {
        inner: store,
        recorder: &recorder,
    };
    let memory = MemoryGit::new(scenario.commits.clone());
    let repo = RepoUrl::new(String::from(REPO));
    for branch in &scenario.existing {
        let pushed = memory
            .fetch_base(&repo, &sha(REAL_SOURCE))
            .and_then(|checkout| {
                let branch = BranchName::parse(branch).ok_or(GitError::UnknownCheckout)?;
                let info = CommitInfo::new("Earlier", "earlier@cases.test", "earlier")
                    .ok_or(GitError::UnknownCheckout)?;
                memory.push(&checkout, &branch, &info)
            });
        assert!(pushed.is_ok(), "existing branch {branch}: {pushed:?}");
    }
    let git = RecordingGit {
        inner: Recording {
            inner: memory,
            recorder: &recorder,
        },
        pushes: Mutex::new(Vec::new()),
        patch_override: scenario.patch_override.clone(),
        patches: Mutex::new(0),
    };
    let rigs = Rigs {
        recorder: &recorder,
        verifier: Recording {
            inner: MemoryVerifier::new(scenario.verifier.clone()),
            recorder: &recorder,
        },
        agent: MemoryAgent::new(AgentScript::default()),
        forge: MemoryForge::new(),
        panicking: scenario.panicking,
        opened: Mutex::new(Vec::new()),
        closed: Mutex::new(0),
    };
    let clock = RecordingClock {
        inner: StepClock::new(1_000, scenario.clock_step),
        recorder: &recorder,
        last: Mutex::new(None),
    };
    let builder = BuildCase {
        cases: &cases,
        git: &git,
        rigs: &rigs,
        clock: &clock,
    };
    let mut results = Vec::new();
    for (k, id) in scenario.runs.iter().enumerate() {
        *recorder.run.lock().unwrap_or_else(PoisonError::into_inner) = k;
        results.push(builder.run(&case_id(id)));
    }
    let calls = recorder
        .calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let mut branches = Vec::new();
    let mut seen: Vec<&String> = Vec::new();
    for id in &scenario.runs {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        if let Some((base, fixed)) = branch_names(&case_id(id)) {
            for branch in [base, fixed] {
                let shown = git.inner.inner.branch(&repo, &branch);
                branches.push((String::from(branch.as_str()), shown));
            }
        }
    }
    let oracle = RelativePath::parse(ORACLE_PATH)
        .unwrap_or_else(|e| panic!("the oracle path {ORACLE_PATH:?}: {e:?}"));
    let oracle_on = branches
        .iter()
        .filter_map(|(name, tip)| {
            let (tip, _) = tip.as_ref()?;
            let checkout = git.inner.inner.fetch_base(&repo, tip).ok()?;
            let held = git.inner.inner.read(&checkout, &oracle).ok()?.is_some();
            Some((name.clone(), held))
        })
        .collect();
    let names: Vec<String> = match &scenario.stub {
        Some(case) => vec![String::from(case.visible.id().as_str())],
        None => scenario
            .cases
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
    };
    let records = names
        .iter()
        .map(|name| {
            (
                name.clone(),
                cases.inner.read(&case_id(name)).map(|case| case.built),
            )
        })
        .collect();
    CasePlayed {
        results,
        calls,
        pushes: git
            .pushes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        branches,
        oracle_on,
        records,
        opened: rigs
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        closed: *rigs.closed.lock().unwrap_or_else(PoisonError::into_inner),
        verifier: rigs.verifier.inner.requests(),
    }
}

/// The guard of the panicking rig: opens a rig of a scenario's kind and
/// asks it for its agent (`agent`) or its forge, as `BuildCase` never does.
/// Returns the calls recorded.
pub fn ask_rig(panicking: bool, agent: bool) -> Vec<CaseCall> {
    let recorder = Recorder::default();
    let rigs = Rigs {
        recorder: &recorder,
        verifier: Recording {
            inner: MemoryVerifier::new(VerifierScript::default()),
            recorder: &recorder,
        },
        agent: MemoryAgent::new(AgentScript::default()),
        forge: MemoryForge::new(),
        panicking,
        opened: Mutex::new(Vec::new()),
        closed: Mutex::new(0),
    };
    let view = CaseView::of(
        &Store::Memory({
            let store = MemoryCases::new();
            store.put(REAL, real_case());
            store
        })
        .read(&case_id(REAL))
        .unwrap_or_else(|e| panic!("the real case reads: {e}")),
    );
    if let Ok(rig) = rigs.open(&view, &sha(REAL_SOURCE), None) {
        if agent {
            let _ = rig.agent();
        } else {
            let _ = rig.forge();
        }
        rig.close();
    }
    let calls = recorder
        .calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    calls.iter().map(|(_, call)| *call).collect()
}

/// For each scenario, in order: `case-app-scenario <name>`, the pretty
/// `Debug` of [`play`]'s result, then `display <k>: <error>` for every run
/// `k` that returned an error.
pub fn render(scenarios: &[CaseScenario]) -> String {
    let mut out = String::new();
    for scenario in scenarios {
        let played = play(scenario);
        // Writing to a String cannot fail.
        let _ = write!(out, "case-app-scenario {}\n{played:#?}\n", scenario.name);
        for (k, result) in played.results.iter().enumerate() {
            if let Err(error) = result {
                let _ = writeln!(out, "display {k}: {error}");
            }
        }
    }
    out
}

/// Texts that stand for hidden values in [`every_build_case_error`]: a
/// fix line, a listed canary, the oracle's path, a truth path and a
/// verifier's output. No error's `Display` or `Debug` may show one.
pub const HIDDEN: [&str; 5] = [
    "for (let i = 0; i < items.length; i++) {",
    "acme/widgets",
    "test/sum.test.js",
    "lib/sum.js",
    "expected 5, received NaN",
];

/// Every variant of [`CaseRefusal`], each listed by the one before it in an
/// exhaustive match.
pub fn every_case_refusal() -> Vec<CaseRefusal> {
    let gate = GateFailure::ReproductionPassedOnBase;
    let mut all = Vec::new();
    let mut next = Some(CaseRefusal::CommitText { key: "base.email" });
    while let Some(refusal) = next {
        next = match &refusal {
            CaseRefusal::CommitText { .. } => Some(CaseRefusal::BranchName),
            CaseRefusal::BranchName => Some(CaseRefusal::ChangeFileForKind(Part::Fix)),
            CaseRefusal::ChangeFileForKind(_) => Some(CaseRefusal::UnknownCommit),
            CaseRefusal::UnknownCommit => Some(CaseRefusal::DoesNotApply(Part::Injection)),
            CaseRefusal::DoesNotApply(_) => Some(CaseRefusal::OracleNotPlaced),
            CaseRefusal::OracleNotPlaced => Some(CaseRefusal::UnreadablePath {
                part: Part::Fix,
                path: UnreadablePath::Change { index: 1 },
            }),
            CaseRefusal::UnreadablePath { .. } => Some(CaseRefusal::NotText {
                part: Part::Oracle,
                index: 0,
            }),
            CaseRefusal::NotText { .. } => Some(CaseRefusal::OracleShape(OracleShape::Changes(2))),
            CaseRefusal::OracleShape(_) => {
                Some(CaseRefusal::FixPolicy(GateFailure::PatchRefused(vec![
                    boneli_domain::PatchViolation::Empty,
                ])))
            }
            CaseRefusal::FixPolicy(_) => Some(CaseRefusal::OverLimitsWithOracle {
                violations: vec![boneli_domain::PatchViolation::TooManyLines { limit: 1000 }],
                fix_files: 1,
                fix_lines: 999,
                oracle_lines: 2,
                oracle_bytes: 64,
            }),
            CaseRefusal::OverLimitsWithOracle { .. } => {
                Some(CaseRefusal::FixTouchesOracle { index: 0 })
            }
            CaseRefusal::FixTouchesOracle { .. } => Some(CaseRefusal::NoTruth),
            CaseRefusal::NoTruth => Some(CaseRefusal::Truth {
                index: 1,
                problem: TruthProblem::Untouched,
            }),
            CaseRefusal::Truth { .. } => Some(CaseRefusal::Reproduction(gate.clone())),
            CaseRefusal::Reproduction(_) => Some(CaseRefusal::FixGate {
                round: 2,
                failure: GateFailure::FixCheckFailed(boneli_domain::FixCheck::Lint),
            }),
            CaseRefusal::FixGate { .. } => None,
        };
        all.push(refusal);
    }
    all
}

/// Every variant of [`BuildCaseError`], chained the same way, every
/// refusal and every `CasesError` and `GitError` among them, with the
/// texts of [`HIDDEN`] in every value that may hold a hidden one.
pub fn every_build_case_error() -> Vec<BuildCaseError> {
    let branches = branch_names(&case_id(REAL)).unwrap_or_else(|| unreachable!());
    let leak = LeakRefusal {
        findings: vec![boneli_domain::Finding {
            class: boneli_domain::LeakClass::FixLine,
            field: boneli_domain::Field::Body,
            offset: 3,
            text: String::from(HIDDEN[0]),
        }],
        stale: vec![
            boneli_domain::Allowance::new(boneli_domain::LeakClass::OracleName, HIDDEN[2])
                .unwrap_or_else(|_| unreachable!()),
        ],
        complete: true,
    };
    let hidden_detail = HIDDEN.join(" ");
    let mut all = Vec::new();
    all.extend(every_cases_error().into_iter().map(BuildCaseError::Cases));
    let mut next = Some(BuildCaseError::Leak(Withheld::new(leak.clone())));
    while let Some(error) = next {
        next = match &error {
            BuildCaseError::Cases(_) => None,
            BuildCaseError::Leak(_) => {
                all.extend(
                    every_case_refusal()
                        .into_iter()
                        .map(BuildCaseError::Refused),
                );
                Some(BuildCaseError::AlreadyPushed {
                    base: branches.0.clone(),
                })
            }
            BuildCaseError::Refused(_) => None,
            BuildCaseError::AlreadyPushed { .. } => Some(BuildCaseError::FixedPushed {
                base: branches.0.clone(),
                fixed: branches.1.clone(),
            }),
            BuildCaseError::FixedPushed { .. } => {
                for error in every_git_error() {
                    let error = match error {
                        GitError::Failed { .. } => GitError::Failed {
                            detail: hidden_detail.clone(),
                        },
                        other => other,
                    };
                    all.push(BuildCaseError::Git {
                        call: GitCall::PatchFix,
                        error: Withheld::new(error),
                    });
                }
                Some(BuildCaseError::Rig {
                    call: RigCall::Open,
                    origin: FaultOrigin::Workload,
                    detail: Withheld::new(hidden_detail.clone()),
                })
            }
            BuildCaseError::Git { .. } => None,
            BuildCaseError::Rig { .. } => {
                // The pod-less rules before the pushes (#403): an origin
                // of each kind, and none.
                for origin in [FaultOrigin::Workload, FaultOrigin::Host] {
                    all.push(BuildCaseError::Verifier {
                        call: VerifierCall::Inputs,
                        failure: Withheld::new(
                            JobFailure::new(&hidden_detail, "", 0).with_origin(origin),
                        ),
                    });
                }
                all.push(BuildCaseError::Verifier {
                    call: VerifierCall::Inputs,
                    failure: Withheld::new(JobFailure::new(&hidden_detail, "", 0)),
                });
                for origin in [FaultOrigin::Workload, FaultOrigin::Host] {
                    all.push(BuildCaseError::Verifier {
                        call: VerifierCall::FirstFix,
                        failure: Withheld::new(
                            JobFailure::new(&hidden_detail, "exit status 1", 0).with_origin(origin),
                        ),
                    });
                }
                Some(BuildCaseError::Verifier {
                    call: VerifierCall::SecondFix,
                    failure: Withheld::new(JobFailure::new(&hidden_detail, "exit status 1", 0)),
                })
            }
            BuildCaseError::Verifier { .. } => None,
        };
        all.push(error);
    }
    all
}

// ------------------------------------------------------------------ Corpus

/// A case id of the corpus.
pub fn case_id(text: &str) -> CaseId {
    CaseId::parse(text).unwrap_or_else(|e| panic!("case id {text:?}: {e:?}"))
}

/// A commit id of the corpus.
pub fn sha(text: &str) -> CommitSha {
    CommitSha::parse(text).unwrap_or_else(|e| panic!("commit {text:?}: {e:?}"))
}

/// A tree path of the corpus.
pub fn tree_path(text: &str) -> TreePath {
    TreePath::parse(text.as_bytes()).unwrap_or_else(|e| panic!("path {text:?}: {e:?}"))
}

/// A tree of `(path, content)` pairs.
pub fn tree(files: &[(&str, &str)]) -> Tree {
    files
        .iter()
        .map(|(path, content)| (tree_path(path), content.as_bytes().to_vec()))
        .collect()
}

/// The package file every tree holds.
pub const PACKAGE: &str = "{ \"name\": \"widgets\", \"type\": \"module\" }\n";

/// The repository's two commits: the real case's source (with the bug)
/// and the injected case's (without it).
pub fn commits() -> Vec<GitCommit> {
    let repo = RepoUrl::new(String::from(REPO));
    vec![
        GitCommit {
            repo: repo.clone(),
            sha: sha(REAL_SOURCE),
            files: tree(&[("lib/sum.js", BUGGY), ("package.json", PACKAGE)]),
        },
        GitCommit {
            repo,
            sha: sha(INJECTED_SOURCE),
            files: tree(&[("lib/sum.js", CORRECT), ("package.json", PACKAGE)]),
        },
    ]
}

/// A diff in the memory adapter's format that writes `content` at `path`.
pub fn write_diff(path: &str, content: &str) -> Vec<u8> {
    pack_diff(&[(tree_path(path), Some(content.as_bytes().to_vec()))])
}

/// The real case's upstream repository (`base.upstream`), a canary.
pub const UPSTREAM: &str = "acme/widgets";

/// The real case's description: a valid case whose fix is [`CORRECT`].
pub fn real_text() -> CaseText {
    CaseText {
        id: String::from(REAL),
        set: String::from("a"),
        category: String::from("code"),
        kind: String::from("real"),
        ticket_source: String::from("github"),
        title: String::from("Cart total is not a number"),
        body: String::from("Adding two items to the cart shows NaN as the total."),
        repository: String::from(REPO),
        upstream: Some(String::from(UPSTREAM)),
        commit: String::from(REAL_SOURCE),
        name: String::from("Case Author"),
        email: String::from("author@cases.test"),
        message: String::from("Base of the case"),
        fix_commits: Some(vec![String::from(FIX_COMMIT)]),
        fixed_on: Some(String::from("2026-01-15")),
        oracle_path: String::from(ORACLE_PATH),
        truth: vec![TruthText {
            path: String::from("lib/sum.js"),
            start: 4,
            end: 4,
            label: String::from("loop bound"),
        }],
        canaries: vec![String::from("widget cart service")],
        allow: Vec::new(),
        probes: Vec::new(),
    }
}

/// The real case as stored.
pub fn real_case() -> MemoryCase {
    MemoryCase {
        text: real_text(),
        fix: Some(write_diff("lib/sum.js", CORRECT)),
        injection: None,
        oracle: ORACLE.as_bytes().to_vec(),
        replica: b"replica".to_vec(),
    }
}

/// The injected case as stored: the injection writes [`BUGGY`].
pub fn injected_case() -> MemoryCase {
    let mut text = real_text();
    text.id = String::from(INJECTED);
    text.set = String::from("b");
    text.kind = String::from("injected");
    text.commit = String::from(INJECTED_SOURCE);
    text.fix_commits = None;
    text.fixed_on = None;
    text.upstream = None;
    text.canaries = Vec::new();
    MemoryCase {
        text,
        fix: None,
        injection: Some(write_diff("lib/sum.js", BUGGY)),
        oracle: ORACLE.as_bytes().to_vec(),
        replica: b"replica".to_vec(),
    }
}

/// Fix checks that pass the fix gate.
pub fn passing() -> FixChecks {
    FixChecks {
        reproduction_test: TestStatus::Passed,
        reproduction_test_unchanged: boneli_domain::CheckStatus::Passed,
        previously_green_tests: boneli_domain::CheckStatus::Passed,
        lint: boneli_domain::CodeCheckStatus::Passed {
            places: std::num::NonZeroU32::MIN,
        },
        typecheck: boneli_domain::CodeCheckStatus::Passed {
            places: std::num::NonZeroU32::MIN,
        },
    }
}

/// A verifier that reproduces and passes both fix gates.
pub fn validating() -> VerifierScript {
    VerifierScript {
        check_reproduction: vec![Response::Answer(TestStatus::FailedOnAssertion)],
        verify_citations: Vec::new(),
        verify_fix: vec![Response::Answer(passing()), Response::Answer(passing())],
    }
}

/// A scenario over both cases.
pub fn scenario(name: &str, verifier: VerifierScript, runs: &[&str]) -> CaseScenario {
    CaseScenario {
        name: String::from(name),
        cases: vec![
            (String::from(REAL), real_case()),
            (String::from(INJECTED), injected_case()),
        ],
        commits: commits(),
        verifier,
        fault: None,
        base: None,
        runs: runs.iter().map(|id| String::from(*id)).collect(),
        panicking: false,
        stub: None,
        existing: Vec::new(),
        patch_override: None,
        clock_step: 10,
    }
}

/// The hand-written scenarios, in a fixed order.
pub fn hand_written() -> Vec<CaseScenario> {
    let mut leak = scenario("leak", validating(), &[REAL]);
    leak.cases[0].1.text.body =
        String::from("Should it be for (let i = 0; i < items.length; i++) { instead?");
    let mut no_reproduction = validating();
    no_reproduction.check_reproduction = vec![
        Response::Answer(TestStatus::Passed),
        Response::Answer(TestStatus::FailedOnAssertion),
    ];
    // A rule of the verifier that needs no pod refuses the case on `B0`,
    // before the pushes (a runner path the fix touches, say, #403): the
    // author's failure, nothing pushed, and the next run, the case
    // corrected (the fault gone), builds it.
    let mut refused_before_the_push =
        scenario("refused-before-the-push", validating(), &[REAL, REAL]);
    refused_before_the_push.fault = Some(CaseFault {
        call: CaseCall::CheckInputs,
        occurrence: 1,
        kind: CaseFaultKind::Fails(Some(FaultOrigin::Workload)),
    });
    // The same refusal over branches an earlier build left: the rules'
    // refusal, not `AlreadyPushed`, since nothing is pushed before them.
    let mut over_branches = scenario(
        "refused-before-the-push-over-branches",
        validating(),
        &[REAL],
    );
    let (base, fixed) = branch_names(&case_id(REAL)).expect("the real case's branch names");
    over_branches.existing = vec![String::from(base.as_str()), String::from(fixed.as_str())];
    over_branches.fault = refused_before_the_push.fault.clone();
    // A refusal after both pushes, which a pushed base that differs from
    // `B0` alone could give now that the pod-less rules run on `B0`
    // first (the `Git` contract's `push-keeps-the-tree` rules that out):
    // the author's failure, both branches stay, and the next run stops at
    // the base push.
    let mut refused_by_the_verifier =
        scenario("refused-by-the-verifier", validating(), &[REAL, REAL]);
    refused_by_the_verifier.fault = Some(CaseFault {
        call: CaseCall::VerifyFix,
        occurrence: 1,
        kind: CaseFaultKind::Fails(Some(FaultOrigin::Workload)),
    });
    vec![
        scenario("real-built", validating(), &[REAL, REAL]),
        scenario("injected-built", validating(), &[INJECTED]),
        scenario("refused-in-pods", no_reproduction, &[REAL, REAL]),
        leak,
        refused_before_the_push,
        over_branches,
        refused_by_the_verifier,
    ]
}

/// The hand-written scenarios the fault matrix varies: a real and an
/// injected case built whole, which make every call the others make.
pub const FAULT_BASES: [&str; 2] = ["real-built", "injected-built"];

/// The fault matrix (ADR-004, D7): for every port call a base of
/// [`FAULT_BASES`] made, one scenario per fault kind of that call. The
/// first clock reading of a run is no fault point: no earlier reading
/// exists to go back from.
pub fn fault_scenarios() -> Vec<CaseScenario> {
    let mut all = Vec::new();
    for base in hand_written()
        .into_iter()
        .filter(|s| FAULT_BASES.contains(&s.name.as_str()))
    {
        let played = play(&base);
        let mut seen: Vec<CaseCall> = Vec::new();
        let mut timed: Vec<usize> = Vec::new();
        for &(run, call) in &played.calls {
            seen.push(call);
            let occurrence = seen.iter().filter(|c| **c == call).count();
            if call == CaseCall::Now && !timed.contains(&run) {
                timed.push(run);
                continue;
            }
            for kind in call.fault_kinds() {
                all.push(CaseScenario {
                    name: format!("fault-{}-{call:?}-{occurrence}-{}", base.name, kind.name())
                        .to_lowercase(),
                    base: Some(base.name.clone()),
                    fault: Some(CaseFault {
                        call,
                        occurrence,
                        kind,
                    }),
                    ..base.clone()
                });
            }
        }
    }
    all
}

/// The corpus: the hand-written scenarios, then the fault matrix.
pub fn scenarios() -> Vec<CaseScenario> {
    let mut all = hand_written();
    all.extend(fault_scenarios());
    all
}
