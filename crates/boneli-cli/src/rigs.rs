//! The benchmark's rigs on this program's adapters (ADR-100, D6 and D10;
//! ADR-119, D1): the one [`CaseRigs`] of `boneli case build`, and of a
//! benchmark round, over the ports, so the in-memory tests run this code
//! and not a stand-in for it.
//!
//! - `check` is the replica adapter's own; `check_inputs` is the
//!   verifier's rules that need no pod, on `BuildCase`'s own git (ADR-116),
//!   timed for its line.
//! - `open` fetches the base, prepares the replica from its snapshot under
//!   one egress session of the replica's own hosts, as `boneli debug` does
//!   ([`crate::stages`]), and builds the verifier on the prepared layer;
//!   the agent comes from the command ([`RigAgents`]), the forge is the
//!   in-memory one, so a rig reaches no forge.
//! - `close` releases the prepared layer. A release that fails, and an
//!   egress session that could not be ended, is counted
//!   ([`CliCaseRigs::left`]): the command goes on and ends with 1.
//!
//! What a rig did is kept as a [`RigEntry`] for the terminal lines, which
//! take its enums and numbers only.

use std::cell::{Cell, RefCell};

use boneli_app::{
    Agent, CaseRig, CaseRigs, CaseView, CheckoutId, Clock, ControlAnswers, EgressError,
    EgressSession, Evidence, Forge, Git, JobFailure, PreparedId, Replica, RigFailure,
    RootCauseReport, SuiteInfo, TriageReport, Verifier, Written,
};
use boneli_domain::{
    CaseId, Citation, CitationStatus, CommitSha, FixChecks, TestStatus, Transcript, TriageVerdict,
};
use boneli_egress_process::Finished;
use boneli_memory::{AgentScript, MemoryAgent, MemoryForge, Response};

use crate::debug::{RunVerifier, Verifiers};
use crate::egress::Sessions;
use crate::log::{Level, Log};
use crate::stages::{self, Held, Origin, PrepareOn, PrepareRecord};

/// The ports every rig of a command shares. The git adapter and the
/// verifier are a case's own ([`CliCaseRigs::new`]).
#[derive(Clone, Copy)]
pub struct RigPorts<'a> {
    /// The replica adapter.
    pub replica: &'a dyn Replica,
    /// The egress sessions of the prepares.
    pub sessions: &'a dyn Sessions,
    /// Where the prepares' egress logs go.
    pub evidence: &'a dyn Evidence,
    /// Times the steps.
    pub clock: &'a dyn Clock,
    /// The log.
    pub log: &'a Log,
}

/// The agent of one rig and the models it reports: what
/// [`CaseRig::reported_models`] returns for the rig (ADR-115, D6), so an
/// agent of this program cannot be wired into a rig without saying which
/// models its jobs ran under.
pub trait RigAgent: Agent {
    /// The model ids the agent reported in its usage for the jobs it ran,
    /// each once (the `modelUsage` keys of a Claude Code job); empty for
    /// an agent that runs no model.
    fn reported_models(&self) -> Vec<String>;
}

/// A scripted agent runs no model, so it reports none.
impl RigAgent for MemoryAgent {
    fn reported_models(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Where the agent of each rig comes from.
pub trait RigAgents {
    /// The agent of the rig on `view` at `base`, whose replica is the layer
    /// `prepared`: a control's answers when `control` holds them, else the
    /// command's own. An error is a rig that did not open: the layer is
    /// released and nothing was paid for.
    fn agent(
        &self,
        view: &CaseView,
        base: &CommitSha,
        prepared: &PreparedId,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn RigAgent + '_>, RigFailure>;
}

/// The agents of a build, which asks none (ADR-100, D6): each answers
/// nothing, so a job fails without a call of anything, and runs no model,
/// so it reports none.
#[derive(Clone, Copy, Debug)]
pub struct NoAgent;

impl RigAgents for NoAgent {
    fn agent(
        &self,
        _: &CaseView,
        _: &CommitSha,
        _: &PreparedId,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn RigAgent + '_>, RigFailure> {
        let script = control.map_or_else(AgentScript::default, |c| control_script(&c));
        Ok(Box::new(MemoryAgent::new(script)))
    }
}

/// A control's answers as a script: each job answers once, at no cost.
pub fn control_script(answers: &ControlAnswers) -> AgentScript {
    let verdict = if answers.questions().is_empty() {
        TriageVerdict::Ready
    } else {
        TriageVerdict::NeedsInformation {
            questions: answers.questions().to_vec(),
        }
    };
    let written = |content: &[u8]| {
        vec![Response::Answer(Written {
            content: content.to_vec(),
            cost_micro_usd: 0,
            transcript: Transcript::NotProduced,
        })]
    };
    AgentScript {
        triage: vec![Response::Answer(TriageReport {
            verdict,
            cost_micro_usd: 0,
            transcript: Transcript::NotProduced,
        })],
        write_reproduction: written(answers.test()),
        analyze_root_cause: vec![Response::Answer(RootCauseReport {
            analysis: answers.analysis().to_vec(),
            citations: answers.citations().to_vec(),
            cost_micro_usd: 0,
            transcript: Transcript::NotProduced,
        })],
        write_fix: written(answers.fix()),
    }
}

/// One verifier call of a rig: which, how long, whether it answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// `reproduction`, `citations` or `fix gate`.
    pub what: &'static str,
    /// Its milliseconds.
    pub ms: u64,
    /// Whether it answered; a gate's verdict is not told apart.
    pub ok: bool,
}

/// What one rig did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RigEntry {
    /// The case's id (the root sees it, ADR-100 D2; no line prints it).
    pub case: CaseId,
    /// Whether a control's answers were handed over.
    pub control: bool,
    /// The fetch, snapshot, egress session and prepare, in milliseconds.
    pub open_ms: u64,
    /// `None` when the rig opened; else the failure.
    pub failed: Option<RigFailure>,
    /// The verifier's calls, in order.
    pub calls: Vec<Call>,
    /// How many calls the forge received.
    pub forge: usize,
    /// The prepared layer's release: `None` until the rig closed.
    pub released: Option<bool>,
    /// The close's milliseconds.
    pub close_ms: u64,
}

/// The egress sessions of the rigs, counting those that could not be
/// ended.
pub(crate) struct Watched<'a> {
    pub(crate) inner: &'a dyn Sessions,
    pub(crate) left: &'a Cell<usize>,
}

impl Sessions for Watched<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.inner.open(hosts)
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let finished = self.inner.finish(session);
        if finished.is_err() {
            self.left.set(self.left.get() + 1);
        }
        finished
    }
}

/// The [`CaseRigs`] on one git adapter's case repositories.
pub struct CliCaseRigs<'a> {
    ports: RigPorts<'a>,
    git: &'a dyn Git,
    verifiers: &'a dyn Verifiers,
    agents: &'a dyn RigAgents,
    entries: RefCell<Vec<RigEntry>>,
    inputs: RefCell<Vec<(bool, u64)>>,
    left: Cell<usize>,
}

impl<'a> CliCaseRigs<'a> {
    /// Rigs that fetch through `git` and whose verifiers `verifiers`
    /// builds over the same git adapter.
    pub fn new(
        ports: RigPorts<'a>,
        git: &'a dyn Git,
        verifiers: &'a dyn Verifiers,
        agents: &'a dyn RigAgents,
    ) -> CliCaseRigs<'a> {
        CliCaseRigs {
            ports,
            git,
            verifiers,
            agents,
            entries: RefCell::new(Vec::new()),
            inputs: RefCell::new(Vec::new()),
            left: Cell::new(0),
        }
    }

    /// Every rig opened so far, the failed ones included.
    pub fn entries(&self) -> Vec<RigEntry> {
        self.entries.borrow().clone()
    }

    /// Every `check_inputs` call so far: whether it passed and its
    /// milliseconds (ADR-116).
    pub fn inputs(&self) -> Vec<(bool, u64)> {
        self.inputs.borrow().clone()
    }

    /// How many prepared layers and egress sessions could not be ended.
    pub fn left(&self) -> usize {
        self.left.get()
    }

    fn since(&self, start: u64) -> u64 {
        self.ports.clock.now_ms().saturating_sub(start)
    }

    fn with(&self, index: usize, change: impl FnOnce(&mut RigEntry)) {
        if let Some(entry) = self.entries.borrow_mut().get_mut(index) {
            change(entry);
        }
    }

    /// Releases a prepared layer; a failure is logged and counted.
    fn release(&self, prepared: &PreparedId) -> bool {
        match self.ports.replica.release(prepared) {
            Ok(()) => true,
            Err(e) => {
                self.left.set(self.left.get() + 1);
                let why = format!("releasing the prepared layer: {e}");
                self.ports
                    .log
                    .event(Level::Error, "run.cleanup_failed", [("error", why.into())]);
                false
            }
        }
    }

    /// Fetch, snapshot, egress session, prepare. A layer made before the
    /// stage failed (its egress log was cut) is released.
    fn prepare(&self, view: &CaseView, base: &CommitSha) -> Result<PreparedId, RigFailure> {
        let sessions = Watched {
            inner: self.ports.sessions,
            left: &self.left,
        };
        let on = PrepareOn {
            replica: self.ports.replica,
            sessions: &sessions,
            evidence: self.ports.evidence,
            log: self.ports.log,
        };
        let held = RefCell::new(Held::default());
        let mut record = PrepareRecord::default();
        let prepared = stages::fetch(self.git, view.repo(), base).and_then(|(_, workspace)| {
            stages::prepare(&on, view.replica(), &workspace, &held, &mut record)
        });
        prepared.map_err(|failure| {
            if let Some(made) = held.into_inner().prepared {
                self.release(&made);
            }
            let Origin::Fault(origin) = failure.origin;
            RigFailure {
                detail: format!("{}: {}", failure.stage, failure.detail),
                origin,
            }
        })
    }
}

impl CaseRigs for CliCaseRigs<'_> {
    fn check(&self, view: &CaseView) -> Result<(), RigFailure> {
        self.ports
            .replica
            .check(view.replica())
            .map_err(|e| RigFailure {
                detail: e.to_string(),
                origin: e.origin(),
            })
    }

    fn check_inputs(
        &self,
        view: &CaseView,
        git: &dyn Git,
        base: &CheckoutId,
        test: &[u8],
        fix: &[u8],
    ) -> Result<(), JobFailure> {
        let start = self.ports.clock.now_ms();
        let checked = boneli_verifier_replica::check_inputs(
            git,
            self.ports.replica,
            view.replica(),
            base,
            test,
            fix,
        );
        let ms = self.since(start);
        self.inputs.borrow_mut().push((checked.is_ok(), ms));
        checked
    }

    fn open(
        &self,
        view: &CaseView,
        base: &CommitSha,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn CaseRig + '_>, RigFailure> {
        let start = self.ports.clock.now_ms();
        let prepared = self.prepare(view, base).and_then(|prepared| {
            match self.ports.replica.suites(view.replica()) {
                Ok(suites) => Ok((prepared, suites)),
                Err(e) => {
                    self.release(&prepared);
                    Err(RigFailure {
                        detail: format!("suites: {e}"),
                        origin: e.origin(),
                    })
                }
            }
        });
        let open_ms = self.since(start);
        let index = {
            let mut entries = self.entries.borrow_mut();
            entries.push(RigEntry {
                case: view.visible().id().clone(),
                control: control.is_some(),
                open_ms,
                failed: prepared.as_ref().err().cloned(),
                calls: Vec::new(),
                forge: 0,
                released: None,
                close_ms: 0,
            });
            entries.len() - 1
        };
        let (prepared, suites) = prepared?;
        let agent = match self.agents.agent(view, base, &prepared, control) {
            Ok(agent) => agent,
            Err(failure) => {
                let released = self.release(&prepared);
                self.with(index, |entry| {
                    entry.failed = Some(failure.clone());
                    entry.released = Some(released);
                });
                return Err(failure);
            }
        };
        Ok(Box::new(CliRig {
            rigs: self,
            index,
            verifier: Timed {
                inner: self.verifiers.verifier(view.repo(), &prepared),
                clock: self.ports.clock,
                calls: RefCell::new(Vec::new()),
            },
            agent,
            forge: MemoryForge::new(),
            suites,
            prepared,
        }))
    }
}

/// One open rig.
struct CliRig<'s> {
    rigs: &'s CliCaseRigs<'s>,
    index: usize,
    prepared: PreparedId,
    suites: Vec<SuiteInfo>,
    verifier: Timed<'s>,
    agent: Box<dyn RigAgent + 's>,
    forge: MemoryForge,
}

impl CaseRig for CliRig<'_> {
    fn verifier(&self) -> &dyn Verifier {
        &self.verifier
    }

    fn agent(&self) -> &dyn Agent {
        &*self.agent
    }

    fn forge(&self) -> &dyn Forge {
        &self.forge
    }

    fn suites(&self) -> &[SuiteInfo] {
        &self.suites
    }

    /// What the rig's agent reports ([`RigAgent::reported_models`]).
    fn reported_models(&self) -> Vec<String> {
        self.agent.reported_models()
    }

    fn close(self: Box<Self>) {
        let start = self.rigs.ports.clock.now_ms();
        let released = self.rigs.release(&self.prepared);
        let close_ms = self.rigs.since(start);
        let calls = self.verifier.calls.borrow().clone();
        let forge = self.forge.requests().len();
        self.rigs.with(self.index, |entry| {
            entry.released = Some(released);
            entry.calls = calls;
            entry.forge = forge;
            entry.close_ms = close_ms;
        });
    }
}

/// The verifier of a rig, every call timed.
struct Timed<'a> {
    inner: Box<dyn RunVerifier + 'a>,
    clock: &'a dyn Clock,
    calls: RefCell<Vec<Call>>,
}

impl Timed<'_> {
    fn time<T>(
        &self,
        what: &'static str,
        call: impl FnOnce() -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let start = self.clock.now_ms();
        let answer = call();
        let ms = self.clock.now_ms().saturating_sub(start);
        self.calls.borrow_mut().push(Call {
            what,
            ms,
            ok: answer.is_ok(),
        });
        answer
    }
}

impl Verifier for Timed<'_> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.time("reproduction", || self.inner.check_reproduction(base, test))
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.time("citations", || self.inner.verify_citations(base, citations))
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.time("fix gate", || self.inner.verify_fix(base, diff, test))
    }
}
