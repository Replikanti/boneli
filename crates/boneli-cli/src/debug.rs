//! The stages of `boneli debug` (ADR-114, D2): one ticket end to end on a
//! replica. Generic over the ports, as [`mod@crate::run`] is, so every stage
//! and a fault at every port call are tested on `boneli-memory`;
//! [`wire`] builds the real adapters.
//!
//! Before the stages the wiring ([`wire`]) refuses, with 2, a `--base` the
//! forge's branch does not contain ([`check_target`], ADR-114 D3). Then,
//! in order:
//!
//! 1. **seal** the agent's binary as a layer (the pin first);
//! 2. **fetch** the replica's repository at `--base`;
//! 3. **prepare** the replica on that tree, through an egress of its own
//!    list;
//! 4. **base**: the declared code checks' commands are read while the
//!    layer exists, then the verifier's base check runs the fix gate's pod
//!    B alone (ADR-114, D3). A base it finds red ends the run here, before
//!    any paid job and with no run log;
//! 5. **debug**: `DebugTicket` (ADR-002, ADR-004) on the real ports, every
//!    agent job in a replica pod of its own behind an egress session of
//!    its own ([`agent`]);
//! 6. cleanup on every path: the job pods still open are closed, the
//!    prepared and the binary's layers are released and the host ends (the
//!    git root goes);
//! 7. the summary is stored ([`report`]) and its reference printed.
//!
//! The base check and the stages before it are outside the run's budget:
//! they are no job of the run (ADR-002, D3), and the base check spends no
//! provider budget. A failure names its stage (`seal`, `fetch`, `prepare`,
//! `base`, `debug`) and its origin (ADR-087).

pub mod agent;
pub mod report;
pub mod wire;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use boneli_app::{
    Clock, ContainerName, DebugRequest, DebugTicket, EventStore, Evidence, FaultOrigin, Forge,
    ForgeRef, Git, Ids, JobFailure, PreparedId, PullRequest, ReplicaConfig, RepoUrl, Sandbox,
    Verifier,
};
use boneli_domain::{
    Budget, Citation, CitationStatus, CommitSha, EvidenceRef, FixChecks, PatchLimits, RunId, Stage,
    TestStatus, Ticket,
};
use boneli_replica_toml::AgentExtra;
use boneli_verifier_replica::BaseCheck;

use crate::egress::Sessions;
use crate::log::{Level, Log};
use crate::pods::AgentPods;
use crate::run::RunHost;
use crate::stages::{self, Failure, Held, Origin, failure};

pub use agent::{JobAgent, JobAgents, JobSession, PerJob};
pub use report::{DebugSummary, ForgeReference, Gates};

/// The log event of a stage's start.
const STAGE: &str = "debug.stage";

/// What a debug run is about: everything read and checked before the
/// first port call.
#[derive(Clone, Debug)]
pub struct DebugPlan {
    /// The run's id: the git root's name, the run log's and the summary's
    /// (ADR-114, D10).
    pub run: RunId,
    /// The replica's configuration, as the operator wrote it.
    pub replica: ReplicaConfig,
    /// `[repository] url`: the one repository value (ADR-114, D4).
    pub repo: RepoUrl,
    /// `--base`: the commit fetched, prepared, checked and debugged.
    pub base: CommitSha,
    /// `[repository] commit`, reported only (ADR-114, D3).
    pub replica_commit: CommitSha,
    /// The replica's first container, which holds the workspace.
    pub first: ContainerName,
    /// The ticket.
    pub ticket: Ticket,
    /// `[debug.budget]`.
    pub budget: Budget,
    /// `[debug.patch]`.
    pub patch_limits: PatchLimits,
    /// `--previous`, checked before the plan was made.
    pub previous: Option<RunId>,
    /// `--dry-run`.
    pub dry_run: bool,
    /// The agent's share of a pod beyond `[limits.run]` (ADR-106, D6).
    pub extra: AgentExtra,
}

/// A run's verifier: the port, and the base check the CLI runs before the
/// first paid job.
pub trait RunVerifier: Verifier {
    /// As `ReplicaVerifier::check_base`.
    fn check_base(&self, base: &CommitSha) -> Result<BaseCheck, JobFailure>;
}

/// Builds the verifier of one run, on its repository and its prepared
/// layer.
pub trait Verifiers {
    /// The verifier of the run whose repository is `repo` and whose layer
    /// is `prepared`.
    fn verifier(&self, repo: &RepoUrl, prepared: &PreparedId) -> Box<dyn RunVerifier + '_>;
}

/// The ports of one debug run.
pub struct DebugPorts<'a> {
    /// The replica's repository: the fetch, the patch check and the
    /// forge's push.
    pub git: &'a dyn Git,
    /// The replica adapter.
    pub pods: Rc<dyn AgentPods>,
    /// The sandbox of the replica's pods: the binary's layer is sealed and
    /// released there.
    pub sandbox: &'a dyn Sandbox,
    /// The egress sessions of the prepare and of every job.
    pub sessions: &'a dyn Sessions,
    /// The one evidence store: logs, transcripts, the run's evidence and
    /// the summary (ADR-069, D3).
    pub evidence: &'a dyn Evidence,
    /// The run logs.
    pub events: &'a dyn EventStore,
    /// The host.
    pub host: &'a dyn RunHost,
    /// The agent of each job.
    pub agents: &'a dyn JobAgents,
    /// The verifier of the run.
    pub verifiers: &'a dyn Verifiers,
    /// The forge, or the memory forge of a dry run.
    pub forge: &'a dyn Forge,
    /// Measures each job.
    pub clock: &'a dyn Clock,
    /// The run's ids: the plan's id first ([`crate::ids::FirstThen`]).
    pub ids: &'a dyn Ids,
    /// The ids of the jobs' database copies.
    pub pod_ids: Rc<dyn Ids>,
    /// The log.
    pub log: &'a Log,
}

/// The verifier of a run as `DebugTicket` sees it: a failure's origin is
/// noted before `DebugTicket` turns it into a `JobFailed` that has none.
struct NotingVerifier<'a> {
    inner: &'a dyn Verifier,
    noted: &'a Cell<Option<Origin>>,
}

impl NotingVerifier<'_> {
    fn note<T>(&self, result: Result<T, JobFailure>) -> Result<T, JobFailure> {
        if let Err(f) = &result {
            self.noted
                .set(Some(Origin::Fault(f.origin().unwrap_or(FaultOrigin::Host))));
        }
        result
    }
}

impl Verifier for NotingVerifier<'_> {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.note(self.inner.check_reproduction(base, test))
    }

    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        self.note(self.inner.verify_citations(base, citations))
    }

    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.note(self.inner.verify_fix(base, diff, test))
    }
}

/// The forge as `DebugTicket` sees it: every reference it returns is kept
/// for the summary and logged (`forge.reference`) as it comes, so a pull
/// request or a comment that exists is reported even when the run log's
/// append after it fails (ADR-114, D7).
struct NotingForge<'a> {
    inner: &'a dyn Forge,
    log: &'a Log,
    run: &'a RunId,
    kept: &'a RefCell<Vec<ForgeReference>>,
}

impl NotingForge<'_> {
    fn note(
        &self,
        call: &'static str,
        result: Result<ForgeRef, JobFailure>,
    ) -> Result<ForgeRef, JobFailure> {
        if let Ok(reference) = &result {
            let fields = [
                ("run", self.run.as_str().into()),
                ("call", call.into()),
                ("reference", reference.as_str().into()),
            ];
            self.log.event(Level::Info, "forge.reference", fields);
            self.kept.borrow_mut().push(ForgeReference {
                call,
                reference: reference.clone(),
            });
        }
        result
    }
}

impl Forge for NotingForge<'_> {
    fn post_questions(
        &self,
        ticket: &Ticket,
        questions: &[String],
    ) -> Result<ForgeRef, JobFailure> {
        self.note("questions", self.inner.post_questions(ticket, questions))
    }

    fn open_pull_request(&self, request: &PullRequest) -> Result<ForgeRef, JobFailure> {
        self.note("pull_request", self.inner.open_pull_request(request))
    }

    /// Asked before the run ([`check_target`]), never by `DebugTicket`.
    fn contains_base(&self, base: &CommitSha) -> Result<bool, JobFailure> {
        self.inner.contains_base(base)
    }
}

/// Runs `plan` on `ports` and gives the summary, with the reference it
/// was stored under (`None` when the store failed, which the log says as
/// `run.summary_lost`).
pub fn debug(ports: &DebugPorts<'_>, plan: &DebugPlan) -> (DebugSummary, Option<EvidenceRef>) {
    let mut summary = DebugSummary::new(plan);
    let held = RefCell::new(Held::default());
    let jobs = RefCell::new(agent::Jobs::default());
    if let Err(failure) = stages(ports, plan, &held, &jobs, &mut summary) {
        let fields = [
            ("stage", failure.stage.into()),
            ("origin", failure.origin.as_str().into()),
            ("error", failure.detail.as_str().into()),
        ];
        ports.log.event(Level::Error, "debug.failed", fields);
        summary.failure = Some(failure);
    }
    summary.disk_before = ports.host.disk();
    let jobs = jobs.into_inner();
    // Pods a job could not close in its own session: closed now, and a
    // failure kept, whatever it was.
    let mut cleanup = jobs.problems;
    for pods in &jobs.pods {
        if pods.open_pods() != 0 {
            for problem in pods.close_left().problems {
                let problem = format!("closing a job pod left open: {problem}");
                ports.log.event(
                    Level::Error,
                    "run.cleanup_failed",
                    [("error", problem.as_str().into())],
                );
                cleanup.push(problem);
            }
        }
    }
    summary.egress_logs.jobs = jobs.logs;
    summary.jobs = jobs.records;
    cleanup.extend(stages::clean_up(
        ports.pods.replica(),
        ports.sandbox,
        ports.host,
        ports.log,
        held.into_inner(),
    ));
    summary.cleanup.extend(cleanup);
    summary.disk_after = ports.host.disk();
    let stored = match boneli_json::to_string(&summary.to_json()) {
        Ok(text) => match ports.evidence.put(text.as_bytes()) {
            Ok(reference) => Some(reference),
            Err(e) => {
                let fields = [("error", e.to_string().into())];
                ports.log.event(Level::Error, "run.summary_lost", fields);
                None
            }
        },
        Err(e) => {
            let fields = [("error", e.to_string().into())];
            ports.log.event(Level::Error, "run.summary_lost", fields);
            None
        }
    };
    (summary, stored)
}

fn stages(
    ports: &DebugPorts<'_>,
    plan: &DebugPlan,
    held: &RefCell<Held>,
    jobs: &RefCell<agent::Jobs>,
    summary: &mut DebugSummary,
) -> Result<(), Failure> {
    let replica = ports.pods.replica();
    // 1. The binary's layer.
    stages::stage(ports.log, STAGE, "seal");
    let binary = stages::seal(ports.host, ports.sandbox, held)?;

    // 2. The base, at `--base`, from the replica's repository.
    stages::stage(ports.log, STAGE, "fetch");
    let (checkout, base) = stages::fetch(ports.git, &plan.repo, &plan.base)?;

    // 3. The prepare, on the base's own tree.
    stages::stage(ports.log, STAGE, "prepare");
    let on = stages::PrepareOn {
        replica,
        sessions: ports.sessions,
        evidence: ports.evidence,
        log: ports.log,
    };
    let mut record = stages::PrepareRecord::default();
    let prepared = stages::prepare(&on, &plan.replica, &base, held, &mut record);
    summary.egress_logs.prepare = record.log;
    summary.exemptions = record.exemptions;
    let prepared = prepared?;

    // 4. The base check, before any paid job.
    stages::stage(ports.log, STAGE, "base");
    summary.check_commands = replica
        .check_commands(&prepared)
        .map_err(|e| failure("base", e.origin(), e))?;
    let verifier = ports.verifiers.verifier(&plan.repo, &prepared);
    let check = verifier
        .check_base(&plan.base)
        .map_err(|f| failure("base", f.origin().unwrap_or(FaultOrigin::Host), f.detail()))?;
    let count = |n: usize| boneli_json::Value::from(u64::try_from(n).unwrap_or(u64::MAX));
    let fields = [
        ("green", check.green.into()),
        ("passed", check.baseline.passed.into()),
        ("failed", check.baseline.failed.into()),
        ("errored", check.baseline.errored.into()),
        ("skipped", check.baseline.skipped.into()),
        ("problems", count(check.problems.len())),
    ];
    ports.log.event(Level::Info, "debug.base", fields);
    let green = check.green;
    let problems = check.problems.len();
    summary.base_check = Some(check);
    if !green {
        return Err(failure(
            "base",
            FaultOrigin::Workload,
            format!(
                "the base is not green: {problems} problem(s), each in the summary's \
                 base_check; no fix on it could pass the gates"
            ),
        ));
    }

    // What a green gate will have compared (ADR-125, D1): the tree is
    // listed only when a suite declares a part.
    let suites = replica
        .suites(&plan.replica)
        .map_err(|e| failure("base", e.origin(), e))?;
    let scope = boneli_app::base_scope(ports.git, &checkout, &suites)
        .map_err(|e| failure("base", FaultOrigin::Host, e))?;
    summary.baseline_scope.clone_from(&scope);

    // 5. The run.
    stages::stage(ports.log, STAGE, "debug");
    let image_env = ports
        .host
        .image_env()
        .map_err(|e| failure("debug", FaultOrigin::Host, e))?;
    let noted = Cell::new(None);
    let per_job = PerJob {
        agents: ports.agents,
        sessions: ports.sessions,
        evidence: ports.evidence,
        log: ports.log,
        pods: Rc::clone(&ports.pods),
        prepared: prepared.clone(),
        first: plan.first.clone(),
        image_env,
        extra: plan.extra,
        ids: Rc::clone(&ports.pod_ids),
        binary: &binary,
        repo: &plan.repo,
        noted: &noted,
        jobs,
    };
    let noting = NotingVerifier {
        inner: &*verifier as &dyn Verifier,
        noted: &noted,
    };
    let kept = RefCell::new(Vec::new());
    let forge = NotingForge {
        inner: ports.forge,
        log: ports.log,
        run: &plan.run,
        kept: &kept,
    };
    let ticket = DebugTicket {
        agent: &per_job,
        verifier: &noting,
        forge: &forge,
        git: ports.git,
        events: ports.events,
        evidence: ports.evidence,
        clock: ports.clock,
        ids: ports.ids,
    };
    let request = DebugRequest {
        ticket: plan.ticket.clone(),
        base: plan.base.clone(),
        repo: plan.repo.clone(),
        budget: plan.budget,
        patch_limits: plan.patch_limits,
        baseline_scope: scope,
        previous: plan.previous.clone(),
    };
    // A `DebugTicketError` is the runner's in every case: the previous run
    // was checked before anything was made, the ticket and the budget when
    // they were read, and the event store is the runner's.
    let result = ticket.run(request);
    // Kept on every path: a pull request the run log could not record
    // exists all the same.
    summary.forge = kept.take();
    let report = result.map_err(|e| failure("debug", FaultOrigin::Host, e))?;
    summary.spent = Some(report.run.spent());
    summary.transcripts = report.run.transcripts().to_vec();
    if report.run.id() != &plan.run {
        // `FirstThen` makes this impossible; fail closed if a wiring change
        // ever breaks it, since the summary names the plan's id.
        return Err(failure(
            "debug",
            FaultOrigin::Host,
            format!(
                "the run took the id {}, not the planned {}",
                report.run.id().as_str(),
                plan.run.as_str()
            ),
        ));
    }
    if let Stage::Done(outcome) = report.run.stage() {
        summary.job_origin = matches!(outcome, boneli_domain::Outcome::JobFailed { .. })
            .then(|| noted.get().unwrap_or(Origin::Fault(FaultOrigin::Host)));
        summary.outcome = Some(outcome);
    }
    ports.log.event(
        Level::Info,
        "debug.outcome",
        [("outcome", summary.outcome_name().into())],
    );
    // The gates, from the log the run stored: what the operator's report
    // says is what replays.
    match ports.events.load(&plan.run) {
        Ok(log) => summary.gates = Gates::of(&log.events),
        Err(e) => summary
            .cleanup
            .push(format!("reading the run log for the report: {e}")),
    }
    Ok(())
}

/// The prefix of a dry run's id, in place of `run-` (ADR-114, D8).
pub const DRY_RUN_PREFIX: &str = "dry-";

/// The id of the run `plan` will be: drawn from `ids`, with `dry-` in place
/// of its `run-` under `--dry-run`, so the one value the run log, the
/// summary and `--previous` all carry says whether the run was dry.
pub fn plan_id(ids: &dyn Ids, dry_run: bool) -> RunId {
    let drawn = ids.run_id();
    if !dry_run {
        return drawn;
    }
    let text = drawn.as_str();
    let rest = text.strip_prefix("run-").unwrap_or(text);
    RunId::new(format!("{DRY_RUN_PREFIX}{rest}"))
}

/// Checks `--previous` before anything is made (ADR-114, D2): a live run
/// never takes a dry run's questions, which went to the in-memory forge
/// and so to no reporter (D8); and the run must be in `events`, replay,
/// have ended with triage questions and be about `ticket`. A refusal is
/// logged as `previous.error` with its reason.
pub fn check_previous(
    events: &dyn EventStore,
    previous: &RunId,
    ticket: &Ticket,
    dry_run: bool,
    log: &Log,
) -> bool {
    if !dry_run && previous.as_str().starts_with(DRY_RUN_PREFIX) {
        let fields = [
            ("run", previous.as_str().into()),
            (
                "error",
                "it was a dry run: its questions were posted on the in-memory forge, \
                 which no reporter reads, so a live run cannot take their answers"
                    .into(),
            ),
        ];
        log.event(Level::Error, "previous.error", fields);
        return false;
    }
    match boneli_app::previous_run(events, previous, ticket) {
        Ok(_) => true,
        Err(e) => {
            let fields = [
                ("run", previous.as_str().into()),
                ("error", e.to_string().into()),
            ];
            log.event(Level::Error, "previous.error", fields);
            false
        }
    }
}

/// Checks, before any stage, that the branch the forge opens pull
/// requests into contains `base` (ADR-114, D3): on any other commit the
/// pull request would also carry every commit between that branch and
/// the base, which no gate judged. A base off the branch, and a forge that
/// cannot tell, are each a `base.error` naming the base and the reason.
/// The in-memory forge of a dry run contains every commit, since its pull
/// request goes nowhere.
pub fn check_target(forge: &dyn Forge, base: &CommitSha, log: &Log) -> bool {
    let error = match forge.contains_base(base) {
        Ok(true) => return true,
        Ok(false) => String::from(
            "the branch pull requests go into does not contain it: a pull request on it \
             would also carry every commit between that branch and the base, which no \
             gate judged; debug a commit that branch contains",
        ),
        Err(f) => format!(
            "the forge could not compare it with the branch pull requests go into: {}",
            f.detail()
        ),
    };
    let fields = [("base", base.as_str().into()), ("error", error.into())];
    log.event(Level::Error, "base.error", fields);
    false
}

/// The exit code of a debug run (ADR-114, D9): 0 when it delivered (a dry
/// run's memory pull request included) or ended with triage questions,
/// with no failure, every cleanup done and the summary stored; 1 for
/// everything else. A run refused before its first stage never gets here:
/// it ends with 2 and no summary.
pub fn exit_code(summary: &DebugSummary, stored: Option<&EvidenceRef>) -> u8 {
    if summary.held() && stored.is_some() {
        crate::EXIT_OK
    } else {
        crate::EXIT_FAILED
    }
}

#[cfg(test)]
pub(crate) mod tests;
