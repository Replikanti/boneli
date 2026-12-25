//! The git of a benchmark round (ADR-119, D7): one git root per case,
//! below the program's own work directory, removed when the case's rig
//! closes.
//!
//! - **Why a root per case.** A root keeps every fetch made in it, and a
//!   measured case makes 13 of them (three by `RunBench`, one for the
//!   prepare, four by the jobs, five by the verifier and the scoring). One
//!   such fetch of Cal.diy is 131,097,784 B, so 100 cases in one root would
//!   hold 170 GB (ADR-119, D7).
//! - **The retry.** `RunBench` tries a case again after the last one when
//!   the runner failed to open its rig, with the checkouts of the first
//!   try. So a root stays while its case waits for that try, and goes when
//!   it ends, whatever its outcome.
//! - **What it refuses.** Every push, since a round pushes nothing, and
//!   every fetch of a repository that no case may live in (the rule of
//!   `boneli case build`, asked before each fetch).
//!
//! A checkout is named by its case's place here and the adapter's own id,
//! so a call reaches the root that made the checkout, whichever case is
//! running.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use boneli_app::{
    BranchName, Built, Case, CaseRig, CaseRigs, CaseView, Cases, CasesError, CheckoutId,
    CommitInfo, ControlAnswers, FaultOrigin, Forge, Git, GitError, JobFailure, PreparedId,
    RelativePath, RepoUrl, RigFailure, SourceStamp, SuiteInfo, TreeFiles, Verifier,
    WorkspaceChanges,
};
use boneli_domain::{
    CaseId, Citation, CitationStatus, CommitSha, FixChecks, Patch, Probe, TestStatus,
    UnreadablePath,
};
use boneli_verifier_replica::BaseCheck;

use crate::case_build::RepoCheck;
use crate::case_dirs::CaseRepoRule;
use crate::debug::{RunVerifier, Verifiers};
use crate::log::{Level, Log};

/// One git root and what works on it.
pub trait CaseRoot {
    /// The git adapter on the root.
    fn git(&self) -> &dyn Git;

    /// The verifiers on that adapter.
    fn verifiers(&self) -> &dyn Verifiers;

    /// Removes the root with everything fetched into it. It is called once,
    /// and the error says why something stayed.
    fn remove(&self) -> Result<(), String>;
}

/// Makes the root of a case.
pub trait CaseRoots {
    /// A new, empty root.
    fn open(&self) -> Result<Rc<dyn CaseRoot>, String>;
}

/// What the round keeps of one case.
struct Slot {
    case: CaseId,
    /// The case's root, from its first fetch until it is removed.
    root: Option<Rc<dyn CaseRoot>>,
    /// The runner failed to open the case's rig once: `RunBench` tries it
    /// again after the last case, with the checkouts made here.
    waits: bool,
}

/// The [`Git`] port of a round, and the verifiers of its cases.
pub struct RoundGit<'a> {
    roots: &'a dyn CaseRoots,
    repository: &'a RepoCheck<'a>,
    log: &'a Log,
    slots: RefCell<Vec<Slot>>,
    /// The place in `slots` of the case the round works on.
    current: Cell<usize>,
    left: Cell<usize>,
    refused: RefCell<Vec<(CaseId, CaseRepoRule)>>,
}

impl<'a> RoundGit<'a> {
    /// The git of one round. `repository` is the rule a case's repository
    /// must pass before each fetch.
    pub fn new(
        roots: &'a dyn CaseRoots,
        repository: &'a RepoCheck<'a>,
        log: &'a Log,
    ) -> RoundGit<'a> {
        RoundGit {
            roots,
            repository,
            log,
            slots: RefCell::new(Vec::new()),
            current: Cell::new(0),
            left: Cell::new(0),
            refused: RefCell::new(Vec::new()),
        }
    }

    /// How many roots could not be removed.
    pub fn left(&self) -> usize {
        self.left.get()
    }

    /// The cases whose repository was refused, with the rule.
    pub fn refused(&self) -> Vec<(CaseId, CaseRepoRule)> {
        self.refused.borrow().clone()
    }

    /// Ends the round: every root still there is removed, the one of a case
    /// whose second try never came included.
    pub fn finish(&self) {
        let slots = self.slots.borrow().len();
        for slot in 0..slots {
            self.remove(slot);
        }
    }

    /// The round now works on `case`: what the case before it fetched is no
    /// longer needed, unless that case waits for its second try.
    fn enter(&self, case: &CaseId) {
        let before = self.current.get();
        let known = self.slots.borrow().iter().position(|s| s.case == *case);
        if known != Some(before) {
            let waits = self.slots.borrow().get(before).is_some_and(|s| s.waits);
            if !waits {
                self.remove(before);
            }
        }
        let slot = known.unwrap_or_else(|| {
            let mut slots = self.slots.borrow_mut();
            slots.push(Slot {
                case: case.clone(),
                root: None,
                waits: false,
            });
            slots.len() - 1
        });
        self.current.set(slot);
    }

    /// The rig of the current case did not open. On the runner's side for
    /// the first time the case waits with its root; else it is over.
    fn unopened(&self, origin: FaultOrigin) {
        let slot = self.current.get();
        let waits = match self.slots.borrow_mut().get_mut(slot) {
            Some(s) if origin == FaultOrigin::Host && !s.waits => {
                s.waits = true;
                true
            }
            _ => false,
        };
        if !waits {
            self.remove(slot);
        }
    }

    /// Removes the root of `slot` if it is still there.
    fn remove(&self, slot: usize) {
        let root = self
            .slots
            .borrow_mut()
            .get_mut(slot)
            .and_then(|s| s.root.take());
        let Some(root) = root else { return };
        if let Err(why) = root.remove() {
            self.left.set(self.left.get() + 1);
            let why = format!("removing a case's git root: {why}");
            self.log
                .event(Level::Error, "run.cleanup_failed", [("error", why.into())]);
        }
    }

    /// The root of the current case, made at its first use.
    fn opened(&self) -> Result<(usize, Rc<dyn CaseRoot>), GitError> {
        let slot = self.current.get();
        let open = match self.slots.borrow().get(slot) {
            Some(s) => s.root.clone(),
            None => {
                return Err(GitError::Failed {
                    detail: String::from("a fetch outside of a case"),
                });
            }
        };
        if let Some(root) = open {
            return Ok((slot, root));
        }
        let root = self.roots.open().map_err(|why| GitError::Failed {
            detail: format!("the case's git root: {why}"),
        })?;
        if let Some(s) = self.slots.borrow_mut().get_mut(slot) {
            s.root = Some(Rc::clone(&root));
        }
        Ok((slot, root))
    }

    /// The root `checkout` was made in, and the adapter's id of it. A
    /// checkout whose root is gone is unknown.
    fn made(
        &self,
        checkout: &CheckoutId,
    ) -> Result<(usize, Rc<dyn CaseRoot>, CheckoutId), GitError> {
        let (slot, inner) = checkout
            .as_str()
            .split_once(':')
            .and_then(|(slot, inner)| Some((slot.parse::<usize>().ok()?, inner)))
            .ok_or(GitError::UnknownCheckout)?;
        let root = self
            .slots
            .borrow()
            .get(slot)
            .and_then(|s| s.root.clone())
            .ok_or(GitError::UnknownCheckout)?;
        Ok((slot, root, CheckoutId::new(String::from(inner))))
    }
}

/// The round's id of a checkout made in the root of `slot`.
fn outer(slot: usize, inner: &CheckoutId) -> CheckoutId {
    CheckoutId::new(format!("{slot}:{}", inner.as_str()))
}

impl Git for RoundGit<'_> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        if let Err(rule) = (self.repository)(repo) {
            let slot = self.current.get();
            if let Some(s) = self.slots.borrow().get(slot) {
                self.refused.borrow_mut().push((s.case.clone(), rule));
            }
            return Err(GitError::Failed {
                detail: format!("the case's repository is refused: {}", rule.name()),
            });
        }
        let (slot, root) = self.opened()?;
        let made = root.git().fetch_base(repo, base)?;
        Ok(outer(slot, &made))
    }

    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        let (_, root, inner) = self.made(checkout)?;
        root.git().read(&inner, path)
    }

    fn files(&self, checkout: &CheckoutId) -> Result<TreeFiles, GitError> {
        let (_, root, inner) = self.made(checkout)?;
        root.git().files(&inner)
    }

    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let (slot, root, inner) = self.made(checkout)?;
        let made = root.git().with_files(&inner, files)?;
        Ok(outer(slot, &made))
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        let (_, root, inner) = self.made(checkout)?;
        root.git().snapshot(&inner)
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        let (_, root, inner) = self.made(checkout)?;
        root.git().diff(&inner, workspace)
    }

    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        let (_, root) = self.opened()?;
        root.git().changes_between(from, to)
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        let (slot, root, inner) = self.made(checkout)?;
        let made = root.git().apply(&inner, diff)?;
        Ok(outer(slot, &made))
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        let (from, root, base) = self.made(base)?;
        let (to, _, after) = self.made(after)?;
        if from != to {
            return Err(GitError::UnknownCheckout);
        }
        root.git().patch_between(&base, &after)
    }

    fn push(&self, _: &CheckoutId, _: &BranchName, _: &CommitInfo) -> Result<CommitSha, GitError> {
        Err(GitError::Failed {
            detail: String::from("a benchmark round pushes nothing"),
        })
    }
}

impl Verifiers for RoundGit<'_> {
    fn verifier(&self, repo: &RepoUrl, prepared: &PreparedId) -> Box<dyn RunVerifier + '_> {
        Box::new(RootVerifier {
            root: self.opened().map(|(_, root)| root),
            repo: repo.clone(),
            prepared: prepared.clone(),
        })
    }
}

/// The verifier of one rig. It holds the case's root, so that the root
/// outlives it; the replica's verifier keeps nothing between two calls and
/// is built for each.
struct RootVerifier {
    root: Result<Rc<dyn CaseRoot>, GitError>,
    repo: RepoUrl,
    prepared: PreparedId,
}

impl RootVerifier {
    fn on<T>(
        &self,
        call: impl FnOnce(&dyn RunVerifier) -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        match &self.root {
            Ok(root) => call(&*root.verifiers().verifier(&self.repo, &self.prepared)),
            Err(e) => Err(JobFailure::new(&e.to_string(), "", 0).with_origin(FaultOrigin::Host)),
        }
    }
}

impl Verifier for RootVerifier {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.on(|v| v.check_reproduction(base, test))
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.on(|v| v.verify_citations(base, citations))
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.on(|v| v.verify_fix(base, diff, test))
    }
}

impl RunVerifier for RootVerifier {
    fn check_base(&self, base: &CommitSha) -> Result<BaseCheck, JobFailure> {
        self.on(|v| v.check_base(base))
    }
}

/// The case set of a round: a case read is the case the round works on.
pub struct RoundCases<'a> {
    /// The set.
    pub inner: &'a dyn Cases,
    /// The round's git.
    pub git: &'a RoundGit<'a>,
}

impl Cases for RoundCases<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        self.inner.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.git.enter(id);
        self.inner.read(id)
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
        probe: &Probe,
    ) -> Result<(), CasesError> {
        self.inner.write_probe(id, stamp, probe)
    }
}

/// The rigs of a round: a rig's end is the end of its case's root.
pub struct RoundRigs<'a> {
    /// The rigs.
    pub inner: &'a dyn CaseRigs,
    /// The round's git.
    pub git: &'a RoundGit<'a>,
}

impl CaseRigs for RoundRigs<'_> {
    fn check(&self, view: &CaseView) -> Result<(), RigFailure> {
        self.inner.check(view)
    }

    fn check_inputs(
        &self,
        view: &CaseView,
        git: &dyn Git,
        base: &CheckoutId,
        test: &[u8],
        fix: &[u8],
    ) -> Result<(), JobFailure> {
        self.inner.check_inputs(view, git, base, test, fix)
    }

    fn open(
        &self,
        view: &CaseView,
        base: &CommitSha,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        // The second try of a case comes after the last case was read.
        self.git.enter(view.visible().id());
        match self.inner.open(view, base, control) {
            Ok(rig) => Ok(Box::new(RootRig {
                inner: rig,
                git: self.git,
                slot: self.git.current.get(),
            })),
            Err(failure) => {
                self.git.unopened(failure.origin);
                Err(failure)
            }
        }
    }
}

struct RootRig<'s> {
    inner: Box<dyn CaseRig + 's>,
    git: &'s RoundGit<'s>,
    slot: usize,
}

impl CaseRig for RootRig<'_> {
    fn verifier(&self) -> &dyn Verifier {
        self.inner.verifier()
    }

    fn agent(&self) -> &dyn boneli_app::Agent {
        self.inner.agent()
    }

    fn forge(&self) -> &dyn Forge {
        self.inner.forge()
    }

    fn suites(&self) -> &[SuiteInfo] {
        self.inner.suites()
    }

    fn reported_models(&self) -> Vec<String> {
        self.inner.reported_models()
    }

    fn close(self: Box<Self>) {
        let RootRig { inner, git, slot } = *self;
        inner.close();
        git.remove(slot);
    }
}

#[cfg(test)]
mod tests;
