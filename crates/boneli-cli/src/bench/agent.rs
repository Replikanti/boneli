//! The measured agent of a round (ADR-119, D8): the job agents of `boneli
//! debug` unchanged ([`PerJob`]: one egress session and one pod per job),
//! made per case, held to the one model the round names.
//!
//! A round compares models, so a job another one worked on is worth
//! nothing, and neither is what follows it. At the first such job every
//! later one fails before its session opens, and the round gives no
//! measured aggregate. The configured name is not enough: an alias names
//! another model tomorrow, and claude can go on under another one after a
//! refusal. So the round's jobs switch that off
//! (`ClaudeCodeConfig::one_model`), and the rule reads what claude reports,
//! `modelUsage`: exactly the round's id and no other ([`only_model`]). A job
//! that succeeds and names no model breaks the rule too. `RunBench` gets the
//! ids as well ([`RigAgent::reported_models`]) and ends a round whose case
//! never ran under the round's id (ADR-115, D6).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use boneli_agent_claude_code::{BinaryLayer, JobRecord, only_model};
use boneli_app::{
    Agent, CaseView, ContainerName, ControlAnswers, Evidence, FaultOrigin, FixRequest, Git, Ids,
    JobFailure, PreparedId, RepoUrl, ReproductionRequest, RigFailure, RootCauseReport,
    RootCauseRequest, TriageReport, TriageRequest, Written,
};
use boneli_domain::{CaseId, CommitSha};
use boneli_replica_toml::AgentExtra;

use crate::debug::agent::{Charged, JobAgents, Jobs, PerJob, kept};
use crate::egress::Sessions;
use crate::log::{Level, Log};
use crate::pods::AgentPods;
use crate::rigs::{RigAgent, RigAgents, Watched};
use crate::stages::Origin;

/// What a case's jobs run in.
#[derive(Clone, Debug)]
pub struct CasePod {
    /// The first container of the case's replica.
    pub first: ContainerName,
    /// Its image's environment.
    pub image_env: Vec<(String, String)>,
    /// The layer with the agent's program, sealed once per process.
    pub binary: BinaryLayer,
}

/// Gives each case what its jobs run in.
pub trait MeasuredHost {
    /// The pod parts of the case `view`. An error is a rig that did not
    /// open: nothing was paid for.
    fn case_pod(&self, view: &CaseView) -> Result<CasePod, RigFailure>;
}

/// Makes the job agents of a round, whose git and evidence store are the
/// round's own.
pub trait MeasuredJobs {
    /// The job agents that read `git` and store in `evidence`.
    fn agents<'s>(
        &'s self,
        git: &'s dyn Git,
        evidence: &'s dyn Evidence,
    ) -> Box<dyn JobAgents + 's>;
}

/// What a measured round needs beyond a control's.
pub struct MeasuredPorts<'a> {
    /// The job agents.
    pub jobs: &'a dyn MeasuredJobs,
    /// Each case's pod parts.
    pub host: &'a dyn MeasuredHost,
    /// The replica's pods.
    pub pods: Rc<dyn AgentPods>,
    /// The ids of the pods' directories.
    pub pod_ids: Rc<dyn Ids>,
    /// What the agent adds to the replica's limits.
    pub extra: AgentExtra,
}

/// What one case's jobs left for the private file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseJobs {
    /// The case.
    pub case: CaseId,
    /// Each playbook that was used, `<id> <version>`.
    pub playbooks: Vec<String>,
    /// Each job that reached claude: its name, its charge and every model
    /// its result names.
    pub jobs: Vec<String>,
    /// A job of the case failed because the API did not serve it
    /// ([`unserved`]).
    pub unserved: bool,
}

/// The agents of a measured round.
pub struct RoundAgents<'a> {
    ports: &'a MeasuredPorts<'a>,
    jobs: Box<dyn JobAgents + 'a>,
    sessions: &'a dyn Sessions,
    evidence: &'a dyn Evidence,
    log: &'a Log,
    model: &'a str,
    /// A job was not answered by the round's model alone.
    mismatch: Cell<bool>,
    left: Cell<usize>,
    cases: RefCell<Vec<CaseJobs>>,
}

impl<'a> RoundAgents<'a> {
    /// The agents of one round of the model `model`.
    pub fn new(
        ports: &'a MeasuredPorts<'a>,
        git: &'a dyn Git,
        sessions: &'a dyn Sessions,
        evidence: &'a dyn Evidence,
        log: &'a Log,
        model: &'a str,
    ) -> RoundAgents<'a> {
        RoundAgents {
            ports,
            jobs: ports.jobs.agents(git, evidence),
            sessions,
            evidence,
            log,
            model,
            mismatch: Cell::new(false),
            left: Cell::new(0),
            cases: RefCell::new(Vec::new()),
        }
    }

    /// Whether a job was not answered by the round's model alone.
    pub fn mismatch(&self) -> bool {
        self.mismatch.get()
    }

    /// How many pods, sessions and logs of jobs did not end as they should.
    pub fn left(&self) -> usize {
        self.left.get()
    }

    /// What each case's jobs left, in the order their rigs opened.
    pub fn cases(&self) -> Vec<CaseJobs> {
        self.cases.borrow().clone()
    }

    fn problem(&self, why: String) {
        self.left.set(self.left.get() + 1);
        self.log
            .event(Level::Error, "run.cleanup_failed", [("error", why.into())]);
    }
}

impl RigAgents for RoundAgents<'_> {
    fn agent(
        &self,
        view: &CaseView,
        _: &CommitSha,
        prepared: &PreparedId,
        control: Option<ControlAnswers>,
    ) -> Result<Box<dyn RigAgent + '_>, RigFailure> {
        if control.is_some() {
            // A control's answers are the hidden ones; `RunBench` hands them
            // to a control's rig only, and no paid agent may see them.
            return Err(RigFailure {
                detail: String::from("a measured rig was handed a control's answers"),
                origin: FaultOrigin::Host,
            });
        }
        let pod = self.ports.host.case_pod(view)?;
        let mut cases = self.cases.borrow_mut();
        cases.push(CaseJobs {
            case: view.visible().id().clone(),
            playbooks: Vec::new(),
            jobs: Vec::new(),
            unserved: false,
        });
        Ok(Box::new(MeasuredAgent {
            round: self,
            index: cases.len() - 1,
            repo: view.repo().clone(),
            prepared: prepared.clone(),
            pod,
            noted: Cell::new(None),
            reported: RefCell::new(Vec::new()),
        }))
    }
}

/// Why the models a job reports are not the round's `model` alone, if they
/// are not. A job that failed may report none: no result came.
fn other_models(records: &[JobRecord], model: &str, succeeded: bool) -> Option<String> {
    let silent = records.is_empty() || records.iter().any(|r| r.model_usage.is_empty());
    if succeeded && silent {
        return Some(format!(
            "the job succeeded and names no model, so not the round's model {model}"
        ));
    }
    let others = records
        .iter()
        .any(|r| !r.model_usage.is_empty() && !only_model(&r.model_usage, model));
    others.then(|| {
        let reported: Vec<&str> = records
            .iter()
            .flat_map(|r| r.model_usage.iter().map(|u| u.model.as_str()))
            .collect();
        format!(
            "the job was answered by {}, not by the round's model {model} alone",
            reported.join(", ")
        )
    })
}

/// Whether the API did not serve a failed job with these records: no model
/// answered it, or its result names an HTTP status the agent did not cause.
/// 400 and 413 refuse what a request holds, above all a conversation that
/// outgrew the model's context, and that is the agent's own end; so is a
/// cap the job ran into after an answer. An API failure without a status
/// after the first answer cannot be told from a job that failed on its own
/// (ADR-119, D8).
fn unserved(records: &[JobRecord]) -> bool {
    records
        .iter()
        .all(|r| !r.model_answered && r.model_usage.is_empty())
        || records
            .iter()
            .filter_map(|r| r.api_error_status)
            .any(|status| !matches!(status, 400 | 413))
}

/// One job for the private file.
fn job_line(record: &JobRecord) -> String {
    let models: Vec<&str> = record
        .model_usage
        .iter()
        .map(|u| u.model.as_str())
        .collect();
    format!(
        "job {}: {} µUSD{}, models {}",
        record.job.as_str(),
        record.charged_micro_usd,
        if record.cost_known {
            ""
        } else {
            " (the cap: its cost is unknown)"
        },
        if models.is_empty() {
            String::from("not reported")
        } else {
            models.join(", ")
        }
    )
}

/// The agent of one case.
struct MeasuredAgent<'a> {
    round: &'a RoundAgents<'a>,
    index: usize,
    repo: RepoUrl,
    prepared: PreparedId,
    pod: CasePod,
    noted: Cell<Option<Origin>>,
    /// Every model the case's jobs reported, each once.
    reported: RefCell<Vec<String>>,
}

impl MeasuredAgent<'_> {
    fn job<T: Charged>(
        &self,
        call: impl FnOnce(&PerJob<'_>) -> Result<T, JobFailure>,
    ) -> Result<T, JobFailure> {
        let round = self.round;
        if round.mismatch.get() {
            let why = "not started: an earlier job of the round was not answered by the round's \
                       model alone";
            return Err(JobFailure::new(why, "", 0).with_origin(FaultOrigin::Host));
        }
        let jobs = RefCell::new(Jobs::default());
        // A session that did not end may have left its proxy behind, also
        // when the job itself failed first.
        let sessions = Watched {
            inner: round.sessions,
            left: &round.left,
        };
        let answer = call(&PerJob {
            agents: &*round.jobs,
            sessions: &sessions,
            evidence: round.evidence,
            log: round.log,
            pods: Rc::clone(&round.ports.pods),
            prepared: self.prepared.clone(),
            first: self.pod.first.clone(),
            image_env: self.pod.image_env.clone(),
            extra: round.ports.extra,
            ids: Rc::clone(&round.ports.pod_ids),
            binary: &self.pod.binary,
            repo: &self.repo,
            noted: &self.noted,
            jobs: &jobs,
        });
        let jobs = jobs.into_inner();
        for problem in jobs.problems {
            round.problem(problem);
        }
        // A pod the job could not close is tried once more, before the
        // case's prepared layer is released beneath it.
        for pods in &jobs.pods {
            if pods.open_pods() != 0 {
                for problem in pods.close_left().problems {
                    round.problem(format!("closing a left job pod: {problem}"));
                }
            }
        }
        let mut reported = self.reported.borrow_mut();
        for usage in jobs.records.iter().flat_map(|r| &r.model_usage) {
            if !reported.contains(&usage.model) {
                reported.push(usage.model.clone());
            }
        }
        if let Some(case) = round.cases.borrow_mut().get_mut(self.index) {
            for record in &jobs.records {
                let playbook = format!("{} {}", record.playbook_id, record.playbook_version);
                if !case.playbooks.contains(&playbook) {
                    case.playbooks.push(playbook);
                }
                case.jobs.push(job_line(record));
            }
            case.unserved |= answer.is_err() && unserved(&jobs.records);
        }
        let Some(why) = other_models(&jobs.records, round.model, answer.is_ok()) else {
            return answer;
        };
        round.mismatch.set(true);
        round.log.event(
            Level::Error,
            "bench.model_mismatch",
            [("error", why.as_str().into())],
        );
        Err(kept(&answer, FaultOrigin::Host, &why))
    }
}

impl RigAgent for MeasuredAgent<'_> {
    /// The `modelUsage` keys of the case's jobs (ADR-115, D6). A case with
    /// none ran no job, or only jobs that ended without a result.
    fn reported_models(&self) -> Vec<String> {
        self.reported.borrow().clone()
    }
}

impl Agent for MeasuredAgent<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.job(|agent| agent.triage(request))
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.job(|agent| agent.write_reproduction(request))
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        self.job(|agent| agent.analyze_root_cause(request))
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.job(|agent| agent.write_fix(request))
    }
}
