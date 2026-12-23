//! The agent of a debug run (ADR-114, D2): each of the four jobs runs
//! inside an egress session of its own, on `egress::agent_allowlist()`,
//! with job pods of its own on the prepared layer and the binary's layer,
//! and an agent built for that session's socket ([`JobAgents`]; in the
//! program the Claude Code adapter).
//!
//! The session ends when the job returns, never under a live pod: the
//! pods the adapter left open are closed first, and a close that fails is
//! a cleanup problem of the run (the pod is tried again at the end).
//!
//! A job fails closed when what it ran on cannot be accounted for, and
//! keeps whatever charge and transcript it had:
//!
//! - an egress session that does not open is a `JobFailure` with no
//!   charge and `Transcript::NotRun`, origin `Host`: no model ran;
//! - a job pod whose open failed is the cause of whatever the job then
//!   gave, with the open's origin (ADR-087);
//! - a pod the adapter left open fails the job, origin `Host`;
//! - an egress log that is not whole fails a job that answered, origin
//!   `Host`: the run never acts on a job whose connections are unrecorded.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use boneli_agent_claude_code::{BinaryLayer, JobPods, JobRecord};
use boneli_app::{
    Agent, ContainerName, Evidence, FaultOrigin, FixRequest, Ids, JobFailure, PreparedId, RepoUrl,
    ReproductionRequest, RootCauseReport, RootCauseRequest, TriageReport, TriageRequest, Written,
};
use boneli_domain::{EvidenceRef, Transcript};
use boneli_replica_toml::AgentExtra;

use crate::egress::{self, Sessions};
use crate::log::Log;
use crate::pods::{AgentPods, ReplicaJobPods};
use crate::stages::Origin;

/// What one job's agent is built from.
pub struct JobSession<'a> {
    /// The job's pods.
    pub pods: Rc<dyn JobPods>,
    /// The binary's layer.
    pub binary: &'a BinaryLayer,
    /// The job's egress session's socket on the host.
    pub egress_socket: &'a str,
    /// The run's repository: the one value (ADR-114, D4).
    pub repo: &'a RepoUrl,
}

/// An agent of one job, with the records of what reached its exec.
pub trait JobAgent: Agent {
    /// One record per job that reached the claude exec (ADR-053, D1).
    fn records(&self) -> Vec<JobRecord>;
}

/// Builds the agent of each job.
pub trait JobAgents {
    /// The agent of the job of `session`, or why it cannot be built.
    fn agent<'s>(&'s self, session: JobSession<'_>) -> Result<Box<dyn JobAgent + 's>, String>;
}

/// What the jobs of a run left, for its summary and its cleanup.
#[derive(Default)]
pub struct Jobs {
    /// The adapter's records, in order.
    pub records: Vec<JobRecord>,
    /// Each job's egress log, by the job's phase name, in order.
    pub logs: Vec<(String, Option<EvidenceRef>)>,
    /// Closes that failed inside a job's session.
    pub problems: Vec<String>,
    /// Every job's pods, so the end of the run closes what is still open.
    pub pods: Vec<Rc<ReplicaJobPods>>,
}

/// The `Agent` port of a debug run: one session, one set of job pods and
/// one agent per call.
pub struct PerJob<'a> {
    /// The agent of each job.
    pub agents: &'a dyn JobAgents,
    /// The egress sessions.
    pub sessions: &'a dyn Sessions,
    /// Where the egress logs go.
    pub evidence: &'a dyn Evidence,
    /// The log.
    pub log: &'a Log,
    /// The replica adapter.
    pub pods: Rc<dyn AgentPods>,
    /// The prepared layer every job pod opens from.
    pub prepared: PreparedId,
    /// The first container.
    pub first: ContainerName,
    /// The first container's image `Env`.
    pub image_env: Vec<(String, String)>,
    /// The agent's share of a pod.
    pub extra: AgentExtra,
    /// The ids of the jobs' database copies.
    pub ids: Rc<dyn Ids>,
    /// The binary's layer.
    pub binary: &'a BinaryLayer,
    /// The run's repository.
    pub repo: &'a RepoUrl,
    /// The origin of the last job failure, for the summary: `DebugTicket`
    /// records a `JobFailed` without one.
    pub noted: &'a Cell<Option<Origin>>,
    /// What the jobs left.
    pub jobs: &'a RefCell<Jobs>,
}

/// What a job's answer charged and named.
pub trait Charged {
    /// Its cost and its transcript.
    fn charge(&self) -> (u64, Transcript);
}

impl Charged for TriageReport {
    fn charge(&self) -> (u64, Transcript) {
        (self.cost_micro_usd, self.transcript.clone())
    }
}

impl Charged for Written {
    fn charge(&self) -> (u64, Transcript) {
        (self.cost_micro_usd, self.transcript.clone())
    }
}

impl Charged for RootCauseReport {
    fn charge(&self) -> (u64, Transcript) {
        (self.cost_micro_usd, self.transcript.clone())
    }
}

/// A failure the job's answer did not give: the CLI's, with the answer's
/// charge and transcript kept.
pub(crate) fn kept<T: Charged>(
    answer: &Result<T, JobFailure>,
    origin: FaultOrigin,
    detail: &str,
) -> JobFailure {
    let (cost, transcript) = match answer {
        Ok(answer) => answer.charge(),
        Err(f) => (f.cost_micro_usd(), f.transcript().clone()),
    };
    JobFailure::new(detail, "", cost)
        .with_transcript(transcript)
        .with_origin(origin)
}

impl PerJob<'_> {
    /// Runs one job, `name` (the egress phase's name), through `call`.
    fn job<T: Charged>(
        &self,
        name: &str,
        call: impl FnOnce(&dyn JobAgent) -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let result = self.session(name, call);
        // An adapter failure without an origin fails closed to the host's,
        // as ADR-087 (D2) counts the adapter: the same default as the
        // verifier's.
        if let Err(f) = &result {
            self.noted
                .set(Some(Origin::Fault(f.origin().unwrap_or(FaultOrigin::Host))));
        }
        result
    }

    fn session<T: Charged>(
        &self,
        name: &str,
        call: impl FnOnce(&dyn JobAgent) -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let pods = Rc::new(ReplicaJobPods::new(
            Rc::clone(&self.pods),
            self.prepared.clone(),
            self.first.clone(),
            self.image_env.clone(),
            self.extra,
            Rc::clone(&self.ids),
        ));
        self.jobs.borrow_mut().pods.push(Rc::clone(&pods));
        let hosts = egress::agent_allowlist();
        let phase = egress::phase(
            self.sessions,
            self.evidence,
            self.log,
            name,
            &hosts,
            |broker| {
                let ran = match broker {
                    None => (
                        Err(JobFailure::new("the job got no egress broker", "", 0)
                            .with_origin(FaultOrigin::Host)),
                        Vec::new(),
                    ),
                    Some(broker) => {
                        let session = JobSession {
                            pods: Rc::clone(&pods) as Rc<dyn JobPods>,
                            binary: self.binary,
                            egress_socket: &broker.socket,
                            repo: self.repo,
                        };
                        match self.agents.agent(session) {
                            Ok(agent) => {
                                let answer = call(&*agent);
                                (answer, agent.records())
                            }
                            Err(e) => (
                                Err(JobFailure::new(
                                    &format!("the agent's configuration: {e}"),
                                    "",
                                    0,
                                )
                                .with_origin(FaultOrigin::Host)),
                                Vec::new(),
                            ),
                        }
                    }
                };
                // The session ends when this returns: never under a live pod.
                let left = pods.close_left();
                (ran, left)
            },
        );
        let phase = match phase {
            Ok(phase) => phase,
            Err(e) => {
                return Err(
                    JobFailure::new(&format!("the job's egress session: {e}"), "", 0)
                        .with_origin(FaultOrigin::Host),
                );
            }
        };
        let ((answer, records), left) = phase.value;
        {
            let mut jobs = self.jobs.borrow_mut();
            jobs.records.extend(records);
            jobs.logs.push((name.to_owned(), phase.log));
            jobs.problems.extend(
                left.problems
                    .iter()
                    .map(|p| format!("closing a {name} job pod: {p}")),
            );
        }
        if let Some((origin, detail)) = pods.open_failure() {
            return Err(kept(&answer, origin, &format!("a job pod: {detail}")));
        }
        if left.pods != 0 {
            let detail = format!("the adapter left {} job pod(s) open", left.pods);
            return Err(kept(&answer, FaultOrigin::Host, &detail));
        }
        if answer.is_ok()
            && let Some(problem) = phase.problem
        {
            let detail = format!("the job's egress log is not a whole record: {problem}");
            return Err(kept(&answer, FaultOrigin::Host, &detail));
        }
        answer
    }
}

impl Agent for PerJob<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.job("triage", |agent| agent.triage(request))
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.job("reproduction", |agent| agent.write_reproduction(request))
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        self.job("root_cause", |agent| agent.analyze_root_cause(request))
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.job("fix", |agent| agent.write_fix(request))
    }
}
