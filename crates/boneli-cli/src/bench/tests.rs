//! `boneli bench` on the in-memory ports (ADR-119): the order of its
//! stages, the round's limit, what it prints and stores, and a fault at
//! every port call it makes. The cases are invented; each is built by
//! `case_build` first, as an operator's are.

use super::*;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::rc::Rc;

use boneli_agent_claude_code::{
    BINARY_PROGRAM, BinaryLayer, JobKind, JobPods, JobRecord, ModelUsage,
};
use boneli_app::{
    Agent, Broker, BrokerName, Built, Case, CaseView, ContainerName, ControlAnswers, EventStore,
    Evidence, FaultOrigin, FixRequest, Git, JobFailure, LayerRef, PreparedId, Refusals, RepoUrl,
    ReproductionRequest, RigFailure, RootCauseReport, RootCauseRequest, SourceStamp, TriageReport,
    TriageRequest, Verifier, WorkspaceBytes, Written, oracle_answers,
};
use boneli_domain::{
    Budget, Citation, CitationStatus, CommitSha, Date, FixChecks, PatchLimits, Probe, TestStatus,
    Transcript, TriageVerdict,
};
use boneli_memory::{
    MemoryCases, MemoryEventStore, MemoryEvidence, SequentialIds, StepClock, pack_tree,
};
use boneli_replica_toml::AgentExtra;
use boneli_verifier_replica::BaseCheck;

use crate::EXIT_CONFIG;
use crate::case_build::tests::{BASKET, CART, FERRY, FLEET, Subject, World, passing};
use crate::case_dirs::CaseRepoRule;
use crate::debug::agent::{JobAgent, JobAgents, JobSession};
use crate::debug::tests::{FEvents, FakePods};
use crate::debug::{RunVerifier, Verifiers};
use crate::faults::{FEvidence, FGit, Faults, INJECTED, host_fault, job_failure};
use crate::log::tests::{Lines, text};

use agent::{CasePod, MeasuredHost, MeasuredJobs};
use git::CaseRoot;

/// One case's budget and one job's cap: 150,000 µUSD a case at most.
const CASE: u64 = 100_000;
const JOB: u64 = 50_000;
/// What each scripted job costs. Four of them end below [`CASE`].
const COST: u64 = 10_000;
const MODEL: &str = "model-a";

/// How many git roots were made and are still there.
#[derive(Default)]
pub(crate) struct Counts {
    pub(crate) live: Cell<usize>,
    pub(crate) opened: Cell<usize>,
}

/// Judges by content: a test fails on a base and passes on a fixed commit,
/// and a fix passes when it holds the corrected line.
#[derive(Clone)]
struct Judges {
    f: Rc<Faults>,
    fixed: Rc<RefCell<Vec<CommitSha>>>,
    /// Passes every fix: a broken scoring.
    lax: Rc<Cell<bool>>,
}

impl Verifiers for Judges {
    fn verifier(&self, _: &RepoUrl, _: &PreparedId) -> Box<dyn RunVerifier + '_> {
        Box::new(Judge { by: self })
    }
}

struct Judge<'a> {
    by: &'a Judges,
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

impl Verifier for Judge<'_> {
    fn check_reproduction(&self, base: &CommitSha, _: &[u8]) -> Result<TestStatus, JobFailure> {
        if self.by.f.hit("verifier.check_reproduction") {
            return Err(job_failure());
        }
        Ok(if self.by.fixed.borrow().contains(base) {
            TestStatus::Passed
        } else {
            TestStatus::FailedOnAssertion
        })
    }

    fn verify_citations(
        &self,
        _: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        if self.by.f.hit("verifier.verify_citations") {
            return Err(job_failure());
        }
        Ok(vec![CitationStatus::Verified; citations.len()])
    }

    fn verify_fix(&self, _: &CommitSha, diff: &[u8], _: &[u8]) -> Result<FixChecks, JobFailure> {
        if self.by.f.hit("verifier.verify_fix") {
            return Err(job_failure());
        }
        Ok(if self.by.lax.get() || holds(diff, "i < items") {
            passing()
        } else {
            FixChecks {
                reproduction_test: TestStatus::FailedOnAssertion,
                ..passing()
            }
        })
    }
}

impl RunVerifier for Judge<'_> {
    fn check_base(&self, _: &CommitSha) -> Result<BaseCheck, JobFailure> {
        unreachable!("a round checks no replica baseline")
    }
}

/// The git roots, all over one set of repositories.
pub(crate) struct FRoots {
    f: Rc<Faults>,
    git: Rc<FGit>,
    judges: Judges,
    pub(crate) counts: Rc<Counts>,
}

impl FRoots {
    pub(crate) fn new(f: &Rc<Faults>, git: &Rc<FGit>) -> FRoots {
        FRoots {
            f: Rc::clone(f),
            git: Rc::clone(git),
            judges: Judges {
                f: Rc::clone(f),
                fixed: Rc::default(),
                lax: Rc::default(),
            },
            counts: Rc::default(),
        }
    }
}

struct FRoot {
    f: Rc<Faults>,
    git: Rc<FGit>,
    judges: Judges,
    counts: Rc<Counts>,
}

impl CaseRoots for FRoots {
    fn open(&self) -> Result<Rc<dyn CaseRoot>, String> {
        if self.f.hit("roots.open") {
            return Err(String::from(INJECTED));
        }
        self.counts.opened.set(self.counts.opened.get() + 1);
        self.counts.live.set(self.counts.live.get() + 1);
        Ok(Rc::new(FRoot {
            f: Rc::clone(&self.f),
            git: Rc::clone(&self.git),
            judges: self.judges.clone(),
            counts: Rc::clone(&self.counts),
        }))
    }
}

impl CaseRoot for FRoot {
    fn git(&self) -> &dyn Git {
        &*self.git
    }

    fn verifiers(&self) -> &dyn Verifiers {
        &self.judges
    }

    fn remove(&self) -> Result<(), String> {
        // As a failed release still releases: only the report tells it.
        self.counts.live.set(self.counts.live.get() - 1);
        if self.f.hit("roots.remove") {
            return Err(String::from(INJECTED));
        }
        Ok(())
    }
}

/// One round's store, kept to be looked at.
struct Kept {
    agent: RoundAgent,
    events: FEvents,
    evidence: FEvidence,
}

struct Held(Rc<Kept>);

impl RoundStore for Held {
    fn events(&self) -> &dyn EventStore {
        &self.0.events
    }

    fn evidence(&self) -> &dyn Evidence {
        &self.0.evidence
    }
}

struct FStores {
    f: Rc<Faults>,
    opened: RefCell<Vec<Rc<Kept>>>,
    lines: RefCell<Vec<String>>,
}

impl FStores {
    fn agents(&self) -> Vec<RoundAgent> {
        self.opened.borrow().iter().map(|k| k.agent).collect()
    }
}

impl RoundStores for FStores {
    fn open(&self, agent: RoundAgent) -> Result<Box<dyn RoundStore>, String> {
        if self.f.hit("stores.open") {
            return Err(String::from(INJECTED));
        }
        let kept = Rc::new(Kept {
            agent,
            events: FEvents {
                inner: MemoryEventStore::new(),
                f: Rc::clone(&self.f),
            },
            evidence: FEvidence {
                inner: MemoryEvidence::new(),
                f: Rc::clone(&self.f),
            },
        });
        self.opened.borrow_mut().push(Rc::clone(&kept));
        Ok(Box::new(Held(kept)))
    }

    fn record(&self, lines: &[String]) -> Result<(), String> {
        if self.f.hit("stores.record") {
            return Err(String::from(INJECTED));
        }
        self.lines.borrow_mut().extend(lines.iter().cloned());
        Ok(())
    }

    fn name(&self) -> String {
        String::from("round-1")
    }
}

/// Who gives each case its pod parts.
struct FHost {
    f: Rc<Faults>,
    /// The calls, from 0, that fail on the runner's side.
    fails: BTreeSet<usize>,
    calls: Cell<usize>,
}

impl MeasuredHost for FHost {
    fn case_pod(&self, _: &CaseView) -> Result<CasePod, RigFailure> {
        let call = self.calls.get();
        self.calls.set(call + 1);
        if self.f.hit("host.case_pod") || self.fails.contains(&call) {
            return Err(RigFailure {
                detail: String::from(INJECTED),
                origin: FaultOrigin::Host,
            });
        }
        Ok(CasePod {
            first: ContainerName::parse("app").expect("a name"),
            image_env: Vec::new(),
            binary: BinaryLayer {
                layer: LayerRef::new(String::from("claude")),
                program: String::from(BINARY_PROGRAM),
            },
        })
    }
}

/// The measured agent: it answers each case with the case's own answers,
/// since every case here is about the same code.
struct FJobs {
    f: Rc<Faults>,
    answers: Option<ControlAnswers>,
    workspace: Vec<u8>,
    /// The models each job's result names; with none the job fails.
    models: Vec<&'static str>,
    /// The one job that ends in another way.
    end: Option<JobEnd>,
    cost: u64,
    /// Jobs that opened a pod, so jobs that were paid for.
    started: Cell<usize>,
}

/// How one job ends, where it is not with the answer of the others.
#[derive(Clone, Copy)]
struct JobEnd {
    /// Which job of the round, from 1.
    job: usize,
    succeeds: bool,
    /// Its record, as [`JobRecord`] has it.
    models: &'static [&'static str],
    model_answered: bool,
    api_error_status: Option<u64>,
}

struct Answering<'s> {
    jobs: &'s FJobs,
    evidence: &'s dyn Evidence,
}

impl MeasuredJobs for FJobs {
    fn agents<'s>(&'s self, _: &'s dyn Git, evidence: &'s dyn Evidence) -> Box<dyn JobAgents + 's> {
        Box::new(Answering {
            jobs: self,
            evidence,
        })
    }
}

impl JobAgents for Answering<'_> {
    fn agent<'s>(&'s self, session: JobSession<'_>) -> Result<Box<dyn JobAgent + 's>, String> {
        if self.jobs.f.hit("jobs.agent") {
            return Err(String::from(INJECTED));
        }
        Ok(Box::new(OneJob {
            by: self,
            pods: session.pods,
            layer: session.binary.layer.clone(),
            socket: session.egress_socket.to_owned(),
            records: RefCell::new(Vec::new()),
        }))
    }
}

struct OneJob<'a> {
    by: &'a Answering<'a>,
    pods: Rc<dyn JobPods>,
    layer: LayerRef,
    socket: String,
    records: RefCell<Vec<JobRecord>>,
}

impl OneJob<'_> {
    fn answers(&self) -> &ControlAnswers {
        self.by.jobs.answers.as_ref().expect("a built case")
    }

    /// One job: a pod, a stored transcript and a record. Gives what the
    /// answer cost and where its transcript is.
    fn run(&self, job: JobKind) -> Result<(u64, Transcript), JobFailure> {
        let jobs = self.by.jobs;
        let egress = Broker {
            name: BrokerName::parse("egress").expect("a name"),
            socket: self.socket.clone(),
        };
        let pod = self
            .pods
            .open(
                job,
                WorkspaceBytes::new(jobs.workspace.clone()),
                std::slice::from_ref(&self.layer),
                egress,
            )
            .map_err(|e| JobFailure::new(&format!("the job pod: {e}"), "", 0))?;
        jobs.started.set(jobs.started.get() + 1);
        self.pods
            .close(&pod.sandbox)
            .map_err(|e| JobFailure::new(&format!("closing the job pod: {e}"), "", 0))?;
        let reference = self
            .by
            .evidence
            .put(format!("transcript {}", jobs.started.get()).as_bytes())
            .map_err(|e| JobFailure::new(&format!("the transcript: {e}"), "", 0))?;
        let end = jobs
            .end
            .filter(|end| end.job == jobs.started.get())
            .unwrap_or(JobEnd {
                job: jobs.started.get(),
                succeeds: !jobs.models.is_empty(),
                models: &[],
                model_answered: !jobs.models.is_empty(),
                api_error_status: None,
            });
        let models = match jobs.end {
            Some(e) if e.job == end.job => end.models,
            _ => jobs.models.as_slice(),
        };
        self.records.borrow_mut().push(JobRecord {
            job,
            playbook_id: String::from("p"),
            playbook_version: "a".repeat(64),
            transcript: Some(reference.clone()),
            status: String::from("success"),
            charged_micro_usd: jobs.cost,
            cost_known: true,
            subtype: None,
            num_turns: Some(3),
            model_usage: models
                .iter()
                .map(|model| ModelUsage {
                    model: String::from(*model),
                    input_tokens: Some(1),
                    output_tokens: Some(1),
                    cache_read_input_tokens: None,
                    cache_creation_input_tokens: None,
                    web_search_requests: None,
                    cost_usd: None,
                    cost_basis: None,
                })
                .collect(),
            model_answered: end.model_answered,
            api_error_status: end.api_error_status,
            permission_denials: 0,
            refusals: Refusals::none(),
            max_line_values: 0,
            playbook_lines_withheld: 0,
        });
        let transcript = Transcript::Stored(reference);
        if !end.succeeds || jobs.f.hit("agent.job") {
            return Err(JobFailure::new(INJECTED, "exit status 70", jobs.cost)
                .with_transcript(transcript)
                .with_origin(host_fault()));
        }
        Ok((jobs.cost, transcript))
    }

    fn written(&self, job: JobKind, content: &[u8]) -> Result<Written, JobFailure> {
        let (cost_micro_usd, transcript) = self.run(job)?;
        Ok(Written {
            content: content.to_vec(),
            cost_micro_usd,
            transcript,
        })
    }
}

impl Agent for OneJob<'_> {
    fn triage(&self, _: &TriageRequest) -> Result<TriageReport, JobFailure> {
        let (cost_micro_usd, transcript) = self.run(JobKind::Triage)?;
        Ok(TriageReport {
            verdict: TriageVerdict::Ready,
            cost_micro_usd,
            transcript,
        })
    }

    fn write_reproduction(&self, _: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.written(JobKind::Reproduction, self.answers().test())
    }

    fn analyze_root_cause(&self, asked: &RootCauseRequest) -> Result<RootCauseReport, JobFailure> {
        let (cost_micro_usd, transcript) = self.run(JobKind::RootCause)?;
        Ok(RootCauseReport {
            analysis: self.answers().analysis().to_vec(),
            // The cases share their code, not their commit.
            citations: self
                .answers()
                .citations()
                .iter()
                .map(|c| Citation {
                    sha: asked.base.clone(),
                    ..c.clone()
                })
                .collect(),
            cost_micro_usd,
            transcript,
        })
    }

    fn write_fix(&self, _: &FixRequest) -> Result<Written, JobFailure> {
        self.written(JobKind::Fix, self.answers().fix())
    }
}

impl JobAgent for OneJob<'_> {
    fn records(&self) -> Vec<JobRecord> {
        self.records.borrow().clone()
    }
}

/// The case set as it changes once the round of `at` opened its store.
struct Late<'a> {
    inner: &'a MemoryCases,
    stores: &'a FStores,
    at: RoundAgent,
    /// The case that is not listed before.
    hidden: Option<&'static str>,
    change: &'a dyn Fn(&MemoryCases),
    done: Cell<bool>,
}

impl Late<'_> {
    fn now(&self) -> bool {
        let now = self.done.get() || self.stores.agents().last() == Some(&self.at);
        if now && !self.done.replace(true) {
            (self.change)(self.inner);
        }
        now
    }
}

impl Cases for Late<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        let now = self.now();
        let mut ids = self.inner.ids()?;
        ids.retain(|id| now || self.hidden != Some(id.as_str()));
        Ok(ids)
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        self.now();
        self.inner.read(id)
    }

    fn write_built(&self, _: &CaseId, _: &SourceStamp, _: &Built) -> Result<(), CasesError> {
        unreachable!("a round builds nothing")
    }

    fn write_probe(&self, _: &CaseId, _: &SourceStamp, _: &Probe) -> Result<(), CasesError> {
        unreachable!("a round probes nothing")
    }
}

/// A case set with one case that cannot be read.
struct Broken<'a> {
    inner: &'a MemoryCases,
    case: &'static str,
    /// Whether the listing finds it already.
    ids: bool,
}

impl Broken<'_> {
    fn error(&self) -> CasesError {
        CasesError::Invalid {
            case: String::from(self.case),
            key: String::from("ticket.md"),
            detail: String::from("not UTF-8"),
        }
    }
}

impl Cases for Broken<'_> {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        if self.ids {
            return Err(self.error());
        }
        self.inner.ids()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        if id.as_str() == self.case {
            return Err(self.error());
        }
        self.inner.read(id)
    }

    fn write_built(&self, _: &CaseId, _: &SourceStamp, _: &Built) -> Result<(), CasesError> {
        unreachable!("a round builds nothing")
    }

    fn write_probe(&self, _: &CaseId, _: &SourceStamp, _: &Probe) -> Result<(), CasesError> {
        unreachable!("a round probes nothing")
    }
}

/// A case set, the ports of a round over it and the round.
struct Bed {
    w: World,
    subjects: Vec<Subject>,
    roots: FRoots,
    stores: FStores,
    jobs: FJobs,
    host: FHost,
    file: RoundFile,
    cap: Option<u64>,
    /// Refuse every repository from this call of the rule on, from 1.
    refuse_from: Option<usize>,
}

/// A command's end.
struct Ended {
    code: u8,
    stdout: String,
    log: Lines,
}

impl Ended {
    fn has(&self, line: &str) -> bool {
        self.stdout.lines().any(|l| l == line)
    }

    fn line(&self, line: &str) {
        assert!(self.has(line), "no line {line:?} in\n{}", self.stdout);
    }

    /// The agents whose aggregates were printed.
    fn agents(&self) -> Vec<&str> {
        self.stdout
            .lines()
            .filter_map(|l| l.strip_prefix("agent "))
            .collect()
    }

    /// The measured aggregate.
    fn measured(&self) -> &str {
        self.stdout
            .split_once("agent measured\n")
            .expect("a measured aggregate")
            .1
    }
}

fn date(text: &str) -> Date {
    Date::parse(text).expect("a date")
}

fn bound(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("not zero")
}

fn round_file() -> RoundFile {
    RoundFile {
        label: String::from("round one"),
        model: String::from(MODEL),
        cutoff: Some(date("2026-01-01")),
        controls: vec![RoundAgent::Decoy, RoundAgent::Questions],
        budget: Budget {
            cost_micro_usd: CASE,
            duration_ms: 1_800_000,
        },
        max_round_cost_micro_usd: 450_000,
        patch_limits: PatchLimits {
            max_changed_files: bound(25),
            max_changed_lines: bound(1_000),
            max_changed_bytes: bound(42_000),
        },
        bytes: Vec::new(),
    }
}

impl Bed {
    /// A set of `subjects`, all built.
    fn new(subjects: &[Subject]) -> Bed {
        Bed::built(subjects, subjects.len())
    }

    /// A set of `subjects`, the first `built` of them built.
    fn built(subjects: &[Subject], built: usize) -> Bed {
        let w = World::new(subjects);
        let ids: Vec<CaseId> = subjects.iter().take(built).map(Subject::id).collect();
        if built > 0 {
            assert_eq!(w.run_on(&ids, w.out.path()).code, EXIT_OK, "the build");
        }
        let roots = FRoots::new(&w.f, &w.gits.git);
        let mut answers = None;
        for id in &ids {
            let case = w.cases.inner.read(id).expect("a case");
            let made = case.built.as_ref().expect("a built case");
            roots.judges.fixed.borrow_mut().push(made.fixed.clone());
            answers = Some(oracle_answers(&*w.gits.git, &case).expect("answers"));
        }
        // From here on only the round's calls count.
        w.f.calls.borrow_mut().clear();
        w.judged.borrow_mut().clear();
        let workspace = subjects
            .first()
            .map(|s| pack_tree(&s.commit().files))
            .unwrap_or_default();
        Bed {
            stores: FStores {
                f: Rc::clone(&w.f),
                opened: RefCell::default(),
                lines: RefCell::default(),
            },
            jobs: FJobs {
                f: Rc::clone(&w.f),
                answers,
                workspace,
                models: vec![MODEL],
                end: None,
                cost: COST,
                started: Cell::new(0),
            },
            host: FHost {
                f: Rc::clone(&w.f),
                fails: BTreeSet::new(),
                calls: Cell::new(0),
            },
            subjects: subjects.to_vec(),
            roots,
            w,
            file: round_file(),
            cap: Some(JOB),
            refuse_from: None,
        }
    }

    fn limit(mut self, micro_usd: u64) -> Bed {
        self.file.max_round_cost_micro_usd = micro_usd;
        self
    }

    fn paid(&self) -> Ended {
        self.run(false, &self.w.cases)
    }

    fn dry(&self) -> Ended {
        self.run(true, &self.w.cases)
    }

    /// The command from its checks before the first line on, as the wiring
    /// orders them.
    fn run(&self, dry_run: bool, cases: &dyn Cases) -> Ended {
        let (log, lines) = Lines::log();
        let clock = StepClock::new(1_000, 100);
        let ids = SequentialIds::new();
        let repository = |url: &RepoUrl| {
            let mut judged = self.w.judged.borrow_mut();
            judged.push(String::from(url.as_str()));
            if self.refuse_from.is_some_and(|n| judged.len() >= n) {
                return Err(CaseRepoRule::Clone);
            }
            match self.w.refuses {
                Some((repo, rule)) if repo == url.as_str() => Err(rule),
                _ => Ok(std::path::PathBuf::from("/resolved")),
            }
        };
        let mut stdout = Vec::new();
        let code = 'run: {
            if limit_problem(&self.file, self.cap).is_some() {
                break 'run EXIT_CONFIG;
            }
            let Some(listed) = admitted(cases, &repository, &log, &mut stdout) else {
                break 'run EXIT_CONFIG;
            };
            let ports = BenchPorts {
                cases,
                repository: &repository,
                roots: &self.roots,
                stores: &self.stores,
                replica: &*self.w.replica,
                sessions: &self.w.sessions,
                clock: &clock,
                ids: &ids,
                log: &log,
                measured: (!dry_run).then(|| MeasuredPorts {
                    jobs: &self.jobs,
                    host: &self.host,
                    pods: Rc::new(FakePods {
                        replica: Rc::clone(&self.w.replica),
                        f: Rc::clone(&self.w.f),
                    }),
                    pod_ids: Rc::new(SequentialIds::new()),
                    extra: AgentExtra {
                        memory_bytes: 1,
                        processes: 1,
                    },
                }),
            };
            let plan = BenchPlan {
                file: &self.file,
                job_cap: self.cap,
                dry_run,
                program: Some(String::from("claude 0.0.0")),
            };
            bench(&ports, &plan, listed, &mut stdout)
        };
        let ended = Ended {
            code,
            stdout: String::from_utf8(stdout).expect("UTF-8"),
            log: lines,
        };
        for value in self.subjects.iter().flat_map(Subject::values) {
            assert!(
                !ended.stdout.contains(&value),
                "{value:?} on standard output:\n{}",
                ended.stdout
            );
        }
        ended
    }

    fn assert_nothing_left(&self, what: &str) {
        self.w.assert_nothing_left(what);
        assert_eq!(self.roots.counts.live.get(), 0, "{what}: a case's git root");
    }

    fn private(&self) -> String {
        self.stores.lines.borrow().join("\n")
    }

    fn fetches(&self) -> usize {
        let calls = self.w.f.calls.borrow();
        calls.iter().filter(|c| **c == "git.fetch_base").count()
    }
}

fn hits(metric: Metric, hits: usize, of: usize) -> String {
    format!("{} {hits} of {of}", metric.name())
}

fn excluded(why: Exclusion, n: usize) -> String {
    format!("excluded {} {n}", why.name())
}

const NOTHING_SCORED: &str = "bench: measured: no case was scored: nothing was measured";

const PRIVATE: &str = "bench: the private files are in round-1 in the out directory";

#[test]
fn a_paid_round_runs_every_stage_in_order() {
    let bed = Bed::new(&[CART, BASKET]);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    let own: Vec<&str> = ran
        .stdout
        .lines()
        .filter(|l| l.starts_with("bench: ") || l.starts_with("agent "))
        .collect();
    assert_eq!(
        own,
        [
            "bench: 2 cases listed: at most 300000 of 450000 µUSD",
            "agent oracle",
            "bench: worst case: 2 calibrated cases, 300000 of 450000 µUSD, plus up to one model \
             turn per case: within the limit",
            "agent decoy",
            "agent questions",
            "agent measured",
            PRIVATE,
        ]
    );
    for metric in Metric::ALL {
        let line = hits(metric, 2, 2);
        assert!(ran.measured().lines().any(|l| l == line), "{}", ran.stdout);
    }
    assert_eq!(bed.jobs.started.get(), 8);
    assert_eq!(
        bed.stores.agents(),
        [
            RoundAgent::Oracle,
            RoundAgent::Decoy,
            RoundAgent::Questions,
            RoundAgent::Measured
        ]
    );
    for kept in &*bed.stores.opened.borrow() {
        assert_eq!(kept.events.inner.logs().len(), 2, "{:?}", kept.agent);
    }
    let private = bed.private();
    let version = "a".repeat(64);
    for line in [
        "label round one",
        "model model-a",
        "program claude 0.0.0",
        "case 1: case-0001",
        "case 2: case-0002",
        &format!("case 1: playbook p {version}"),
        "case 1: job triage: 10000 µUSD, models model-a",
        "case 2: job write_fix: 10000 µUSD, models model-a",
    ] {
        assert!(private.lines().any(|l| l == line), "no {line:?}: {private}");
    }
    bed.assert_nothing_left("a paid round");
}

/// The plan's edge case: a dry run needs neither the measured ports nor a
/// job cap, and says what it could not check.
#[test]
fn dry_run_without_a_job_cap() {
    let mut bed = Bed::new(&[CART, BASKET]);
    bed.cap = None;
    let ran = bed.dry();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert_eq!(ran.agents(), ["oracle", "decoy", "questions"]);
    ran.line("bench: 2 cases listed");
    ran.line("bench: the round's limit was not checked: no job cap in the configuration");
    assert_eq!(bed.jobs.started.get(), 0);
    bed.assert_nothing_left("a dry run");
}

#[test]
fn round_limit_one_below_equal_one_above() {
    for (limit, starts) in [(449_999, false), (450_000, true), (450_001, true)] {
        let bed = Bed::new(&[CART, BASKET, FLEET]).limit(limit);
        let ran = bed.paid();
        let code = if starts { EXIT_OK } else { EXIT_FAILED };
        assert_eq!(ran.code, code, "{limit}: {}", ran.stdout);
        assert_eq!(
            bed.jobs.started.get(),
            if starts { 12 } else { 0 },
            "{limit}"
        );
        let verdict = if starts {
            "within the limit"
        } else {
            "above the limit, no paid job started"
        };
        ran.line(&format!(
            "bench: worst case: 3 calibrated cases, 450000 of {limit} µUSD, plus up to one model \
             turn per case: {verdict}"
        ));
        // The limit is checked before the controls are run.
        assert_eq!(ran.agents().contains(&"decoy"), starts, "{limit}");
        bed.assert_nothing_left("a round at its limit");
    }
}

#[test]
fn dry_run_predicts_the_round() {
    for limit in [449_999, 450_000, 450_001] {
        let subjects = [CART, BASKET, FLEET];
        let dry = Bed::new(&subjects).limit(limit).dry();
        let paid = Bed::new(&subjects).limit(limit);
        paid.paid();
        assert_eq!(
            dry.code == EXIT_OK,
            paid.jobs.started.get() > 0,
            "{limit}: {}",
            dry.stdout
        );
        // Above the limit the controls still tell whether they hold.
        assert_eq!(dry.agents(), ["oracle", "decoy", "questions"], "{limit}");
        assert_eq!(
            dry.stdout
                .contains("above the limit, the round would not start"),
            limit == 449_999
        );
    }
}

#[test]
fn a_limit_below_one_case_is_refused_at_the_start() {
    let mut file = round_file();
    file.max_round_cost_micro_usd = 149_999;
    let why = limit_problem(&file, Some(JOB)).expect("a problem");
    assert!(why.contains("at least 150000"), "{why}");
    assert_eq!(limit_problem(&file, None), None);
    file.max_round_cost_micro_usd = 150_000;
    assert_eq!(limit_problem(&file, Some(JOB)), None);

    let bed = Bed::new(&[CART]).limit(149_999);
    let ran = bed.paid();
    assert_eq!((ran.code, ran.stdout.as_str()), (EXIT_CONFIG, ""));
    assert!(bed.w.f.calls.borrow().is_empty());
}

/// The largest budget a file may give leaves no room for a job beside it.
#[test]
fn a_case_budget_at_the_maximum_never_starts() {
    let most = u64::try_from(i64::MAX).expect("positive");
    let mut file = round_file();
    file.budget.cost_micro_usd = most;
    file.max_round_cost_micro_usd = most;
    assert!(limit_problem(&file, Some(1)).is_some());
}

#[test]
fn worst_case_is_exact_at_the_maximum() {
    let most = u64::try_from(i64::MAX).expect("positive");
    assert_eq!(
        worst_case(10_000, most, most),
        184_467_440_737_095_516_140_000
    );
    assert_eq!(worst_case(0, most, most), 0);
    assert_eq!(worst_case(3, CASE, JOB), 450_000);
}

#[test]
fn listed_cases_do_not_refuse_a_round() {
    let bed = Bed::built(&[CART, BASKET, FLEET, FERRY], 3);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    ran.line(
        "bench: 4 cases listed: at most 600000 of 450000 µUSD: too much unless at most 3 are \
         calibrated",
    );
    assert!(ran.stdout.contains("3 calibrated cases, 450000 of 450000"));
    assert_eq!(bed.jobs.started.get(), 12);
}

/// A calibrated case that the cutoff will exclude counts too: the limit is
/// checked before the round decides that.
#[test]
fn the_worst_case_counts_every_calibrated_case() {
    let mut bed = Bed::new(&[CART, BASKET, FLEET]).limit(449_999);
    bed.file.cutoff = None;
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    assert!(ran.stdout.contains("above the limit, no paid job started"));
}

#[test]
fn fixed_on_the_cutoff_is_not_fresh() {
    for (cutoff, scored) in [(Some("2026-01-14"), 1), (Some("2026-01-15"), 0), (None, 0)] {
        let mut bed = Bed::new(&[CART]);
        bed.file.cutoff = cutoff.map(date);
        let ran = bed.paid();
        // A round that scored nothing measured nothing.
        let code = if scored == 0 { EXIT_FAILED } else { EXIT_OK };
        assert_eq!(ran.code, code, "{cutoff:?}: {}", ran.stdout);
        assert_eq!(ran.has(NOTHING_SCORED), scored == 0, "{cutoff:?}");
        assert_eq!(bed.jobs.started.get(), 4 * scored, "{cutoff:?}");
        let before = excluded(Exclusion::BeforeCutoff, 1);
        assert_eq!(
            ran.measured().lines().any(|l| l == before),
            scored == 0,
            "{cutoff:?}: {}",
            ran.stdout
        );
    }
}

/// A case edited after the calibration is stale and one that turned up
/// after it is uncalibrated: neither is paid for, so the checked worst case
/// holds.
#[test]
fn a_late_case_is_not_paid_for() {
    let bed = Bed::new(&[CART, BASKET, FLEET]).limit(300_000);
    let late = Late {
        inner: &bed.w.cases.inner,
        stores: &bed.stores,
        at: RoundAgent::Measured,
        hidden: Some(FLEET.id),
        change: &|cases| {
            assert!(cases.update(BASKET.id, |c| c.text.title.push('!')));
        },
        done: Cell::new(false),
    };
    let ran = bed.run(false, &late);
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    let measured = ran.measured();
    for line in [
        excluded(Exclusion::Stale, 1),
        excluded(Exclusion::Uncalibrated, 1),
    ] {
        assert!(measured.lines().any(|l| l == line), "{line}: {measured}");
    }
    assert_eq!(bed.jobs.started.get(), 4);
}

/// What the cases really cost does not stop a round that started.
#[test]
fn a_running_round_is_never_cut() {
    let mut bed = Bed::new(&[CART, BASKET, FLEET]);
    bed.jobs.cost = 1_000_000;
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    // One job each: it alone is over the case's budget.
    assert_eq!(bed.jobs.started.get(), 3);
    assert!(
        ran.measured()
            .lines()
            .any(|l| l == "cases 3 scored 3 excluded 0"),
        "{}",
        ran.stdout
    );
}

#[test]
fn alias_model_stops_the_round() {
    let mut bed = Bed::new(&[CART, BASKET]);
    bed.jobs.models = vec!["model-a-20260101"];
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    assert_eq!(bed.jobs.started.get(), 1, "a job after the mismatch");
    assert_eq!(ran.agents(), ["oracle", "decoy", "questions"]);
    ran.line(OTHER_MODEL);
    // The rig reports the alias's id, so the round ends at this case and
    // opens no rig for the next (ADR-115, D6).
    ran.line("bench: measured: case 1: the round failed: the agent's model");
    assert_eq!(bed.host.calls.get(), 1);
    assert!(ran.log.events().iter().any(|e| e == "bench.model_mismatch"));
    let private = bed.private();
    for told in [
        "case 1: job triage: 10000 µUSD, models model-a-20260101",
        "case 1: not finished",
        "case 1: the round failed: case case-0001: the agent's usage does not name the round's \
         model; a measured round names the exact model id its agent runs under, never an alias \
         (ADR-115, D5)",
    ] {
        assert!(private.lines().any(|l| l == told), "{told}: {private}");
    }
    bed.assert_nothing_left("another model");
}

const OTHER_MODEL: &str = "bench: measured: a job was not answered by the round's model alone: \
                           no measurement";

/// The round's model beside another one: claude went on under a model of
/// its own choice, so the answer is not the round's model's. Whether the
/// job then failed or not, and whichever job of the round it is.
#[test]
fn a_second_model_beside_the_rounds_stops_the_round() {
    for (job, succeeds) in [(1, true), (4, true), (6, false)] {
        let mut bed = Bed::new(&[CART, BASKET]);
        bed.jobs.end = Some(JobEnd {
            job,
            succeeds,
            models: &[MODEL, "model-b"],
            model_answered: true,
            api_error_status: None,
        });
        let ran = bed.paid();
        assert_eq!(ran.code, EXIT_FAILED, "{job}: {}", ran.stdout);
        ran.line(OTHER_MODEL);
        assert_eq!(bed.jobs.started.get(), job, "a job after the mismatch");
        assert_eq!(ran.agents(), ["oracle", "decoy", "questions"], "{job}");
        // The operator reads which model it was without paying again.
        let private = bed.private();
        let told = "10000 µUSD, models model-a, model-b";
        assert_eq!(private.matches(told).count(), 1, "{private}");
        bed.assert_nothing_left("a second model");
    }
}

/// A job that succeeds and names no model shows nothing about who answered
/// it.
#[test]
fn a_successful_job_without_a_model_stops_the_round() {
    let mut bed = Bed::new(&[CART, BASKET]);
    bed.jobs.end = Some(JobEnd {
        job: 2,
        succeeds: true,
        models: &[],
        model_answered: true,
        api_error_status: None,
    });
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line(OTHER_MODEL);
    assert_eq!(bed.jobs.started.get(), 2);
    let private = bed.private();
    let told = "case 1: job write_reproduction: 10000 µUSD, models not reported";
    assert!(private.lines().any(|l| l == told), "{private}");
}

/// A failed job is the agent's own end once a model answered it, a cap of
/// its own included, and an outage where none did or the API says so.
#[test]
fn an_agents_own_end_is_no_outage() {
    const USED: &[&str] = &[MODEL];
    for (what, models, model_answered, api_error_status, outage) in [
        ("its wall_ms after an answer", &[][..], true, None, false),
        ("its turns", USED, true, None, false),
        ("its context", USED, true, Some(400), false),
        ("a request too large", USED, true, Some(413), false),
        ("its wall_ms without an answer", &[][..], false, None, true),
        ("an outage", &[][..], false, Some(529), true),
        ("an outage after a turn", USED, true, Some(529), true),
        ("a usage limit after a turn", USED, true, Some(429), true),
    ] {
        let mut bed = Bed::new(&[CART, BASKET]);
        bed.jobs.end = Some(JobEnd {
            job: 1,
            succeeds: false,
            models,
            model_answered,
            api_error_status,
        });
        let ran = bed.paid();
        let code = if outage { EXIT_FAILED } else { EXIT_OK };
        assert_eq!(ran.code, code, "{what}: {}", ran.stdout);
        assert_eq!(ran.has(&unserved(1, 2)), outage, "{what}: {}", ran.stdout);
        assert_eq!(
            bed.private().contains("case 1: no model answered, or"),
            outage,
            "{what}"
        );
        // A miss in either case, and the other case is measured.
        assert_eq!(bed.jobs.started.get(), 5, "{what}");
        assert!(ran.measured().lines().any(|l| l == hits(Metric::Fix, 1, 2)));
    }
}

fn unserved(n: usize, of: usize) -> String {
    format!(
        "bench: measured: no model answered, or its API failed, in {n} of {of} runs: the \
         aggregate counts them as misses and is no measurement"
    )
}

/// A round no model answered counts every case as a miss, which measures
/// nothing.
#[test]
fn a_round_without_a_model_is_no_measurement() {
    let mut bed = Bed::new(&[CART, BASKET]);
    bed.jobs.models = Vec::new();
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line(&unserved(2, 2));
    assert!(bed.private().contains("case 2: no model answered, or"));
    bed.assert_nothing_left("no model");
}

#[test]
fn bench_with_no_calibrated_case_pays_nothing() {
    for dry in [false, true] {
        let bed = Bed::new(&[]);
        let ran = if dry { bed.dry() } else { bed.paid() };
        assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
        ran.line("bench: 0 cases listed: at most 0 of 450000 µUSD");
        ran.line("bench: no case is calibrated: nothing to measure");
        assert_eq!(ran.agents(), ["oracle"]);
        assert_eq!(ran.stdout.lines().last(), Some(PRIVATE));
    }
}

#[test]
fn unbuilt_set_pays_nothing() {
    let bed = Bed::built(&[CART, BASKET], 0);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line(&excluded(Exclusion::NotBuilt, 2));
    ran.line("bench: no case is calibrated: nothing to measure");
    assert_eq!((bed.jobs.started.get(), bed.fetches()), (0, 0));
}

#[test]
fn stale_case_is_excluded() {
    let bed = Bed::new(&[CART, BASKET]);
    assert!(
        bed.w
            .cases
            .inner
            .update(CART.id, |c| c.text.title.push('!'))
    );
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert!(
        ran.measured()
            .lines()
            .any(|l| l == excluded(Exclusion::Stale, 1)),
        "{}",
        ran.stdout
    );
    assert_eq!(bed.jobs.started.get(), 4);
    let judged = bed.w.judged.borrow();
    assert!(judged.iter().all(|repo| repo == BASKET.repo), "{judged:?}");
}

#[test]
fn cases_may_share_a_repository() {
    let second = Subject {
        id: "case-0002",
        ..CART
    };
    let bed = Bed::new(&[CART, second]);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert_eq!(bed.jobs.started.get(), 8);
    // Four rounds, and a root of its own for each case in each.
    assert_eq!(bed.roots.counts.opened.get(), 8);
    assert!(bed.private().contains("case 2: case-0002"));
    bed.assert_nothing_left("a shared repository");
}

/// The first and the last case do not open on the runner's side: both are
/// tried again after the last one, on the checkouts of their first try, so
/// no root is made twice.
#[test]
fn retry_after_the_last_case_finds_its_checkouts() {
    let mut bed = Bed::new(&[CART, BASKET, FLEET]);
    bed.host.fails = BTreeSet::from([0, 2]);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert!(
        ran.measured()
            .lines()
            .any(|l| l == "cases 3 scored 3 excluded 0"),
        "{}",
        ran.stdout
    );
    assert_eq!((bed.host.calls.get(), bed.jobs.started.get()), (5, 12));
    assert_eq!(bed.roots.counts.opened.get(), 12);
    bed.assert_nothing_left("a retry");
}

/// A case whose rig opens at neither try is void and was not paid for; its
/// sealed layer and its root are gone.
#[test]
fn a_rig_that_never_opens_is_void() {
    let mut bed = Bed::new(&[CART, BASKET, FLEET]);
    bed.host.fails = BTreeSet::from([0, 3]);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    assert!(
        ran.measured()
            .lines()
            .any(|l| l == excluded(Exclusion::Void, 1)),
        "{}",
        ran.stdout
    );
    assert_eq!(bed.jobs.started.get(), 8);
    assert!(bed.private().contains("case 1: rig failed: Host: "));
    bed.assert_nothing_left("a void case");
}

/// A host that gives no case its pod leaves a round without a score.
#[test]
fn a_round_that_scored_nothing_fails() {
    let mut bed = Bed::new(&[CART, BASKET]);
    bed.host.fails = (0..4).collect();
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    let void = excluded(Exclusion::Void, 2);
    assert!(ran.measured().lines().any(|l| l == void), "{}", ran.stdout);
    ran.line(NOTHING_SCORED);
    assert_eq!((bed.host.calls.get(), bed.jobs.started.get()), (4, 0));
    bed.assert_nothing_left("a round without a score");
}

/// The store fails at the end of the second case: the first is finished
/// and both are paid for, so the private file has them.
#[test]
fn a_round_that_ends_early_keeps_what_was_paid_for() {
    let clean = Bed::new(&[CART, BASKET]);
    assert_eq!(clean.paid().code, EXIT_OK);
    let calls = clean.w.f.calls.borrow().clone();
    let last = calls.iter().rposition(|c| *c == "events.append");
    let bed = Bed::new(&[CART, BASKET]);
    bed.w.f.at.set(last.expect("an append") + 1);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line("bench: measured: case 2: the round failed: the run");
    assert_eq!(ran.agents(), ["oracle", "decoy", "questions"]);
    assert_eq!(bed.jobs.started.get(), 8);
    let whole = clean.private();
    let private = bed.private();
    let measured = |text: &str| -> Vec<String> {
        let (_, own) = text.split_once("agent measured").expect("a section");
        own.lines().map(String::from).collect()
    };
    let (whole, own) = (measured(&whole), measured(&private));
    // Every line of the finished case, as a whole round writes it.
    let first: Vec<&String> = whole.iter().filter(|l| l.starts_with("case 1: ")).collect();
    assert!(first.iter().any(|l| l.contains(": end ")), "{first:?}");
    for line in first {
        assert!(own.contains(line), "no {line:?}: {private}");
    }
    for line in [
        "case 2: case-0002",
        "case 2: not finished",
        "case 2: job write_fix: 10000 µUSD, models model-a",
    ] {
        assert!(own.iter().any(|l| l == line), "no {line:?}: {private}");
    }
    bed.assert_nothing_left("a round that ended early");
}

/// A case that sorts first and turns up while the command runs moves no
/// number: the lines of a case have the number of the start's listing.
#[test]
fn a_late_case_moves_no_number() {
    let mut bed = Bed::new(&[CART, BASKET, FLEET]);
    // The first case of the measured round opens at neither try.
    bed.host.fails = BTreeSet::from([0, 2]);
    let late = Late {
        inner: &bed.w.cases.inner,
        stores: &bed.stores,
        at: RoundAgent::Measured,
        hidden: Some(CART.id),
        change: &|_| {},
        done: Cell::new(false),
    };
    let ran = bed.run(false, &late);
    assert_eq!(ran.code, EXIT_OK, "{}", ran.stdout);
    let private = bed.private();
    let (_, own) = private.split_once("agent measured").expect("a section");
    for line in [
        "case 0: case-0001",
        "case 0: excluded uncalibrated",
        "case 1: case-0002",
        "case 1: excluded void",
        "case 2: yacht-7",
    ] {
        assert!(own.lines().any(|l| l == line), "no {line:?}: {private}");
    }
    assert!(own.contains("case 1: rig failed: Host: "), "{private}");
}

/// The log names no case (ADR-119, D2): an unreadable one is a number and
/// the rule it breaks.
#[test]
fn an_unreadable_case_is_logged_by_its_number() {
    let bed = Bed::new(&[CART, BASKET]);
    let clean = Broken {
        inner: &bed.w.cases.inner,
        case: BASKET.id,
        ids: false,
    };
    let ran = bed.run(false, &clean);
    assert_eq!(ran.code, EXIT_CONFIG);
    assert_eq!(ran.stdout, "bench: case 2 of 2: refused: unreadable\n");
    let errors = |ran: &Ended| -> Vec<String> {
        let refused = ran.log.objects();
        refused.iter().map(|o| text(o, "error")).collect()
    };
    assert_eq!(errors(&ran), ["case 2: ticket.md: not UTF-8"]);

    let set = Broken { ids: true, ..clean };
    let ran = bed.run(false, &set);
    assert_eq!(ran.code, EXIT_CONFIG);
    assert_eq!(errors(&ran), ["case set: ticket.md: not UTF-8"]);
}

/// A scoring that calls a fix that is none a fix pays for nothing.
#[test]
fn a_control_that_hits_stops_the_round() {
    for dry in [false, true] {
        let bed = Bed::new(&[CART]);
        bed.roots.judges.lax.set(true);
        let ran = if dry { bed.dry() } else { bed.paid() };
        assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
        ran.line(
            "bench: decoy: the control did not hold: the scoring is broken, no paid job started",
        );
        assert_eq!(ran.agents(), ["oracle", "decoy"]);
        assert_eq!(bed.jobs.started.get(), 0);
        bed.assert_nothing_left("a broken control");
    }
}

/// A control that scored no case shows nothing about the scoring.
#[test]
fn a_control_without_a_scored_case_stops_the_round() {
    let bed = Bed::new(&[CART]);
    let late = Late {
        inner: &bed.w.cases.inner,
        stores: &bed.stores,
        at: RoundAgent::Decoy,
        hidden: None,
        change: &|cases| {
            assert!(cases.update(CART.id, |c| c.text.title.push('!')));
        },
        done: Cell::new(false),
    };
    let ran = bed.run(false, &late);
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line("bench: decoy: the control did not hold: no case was scored, no paid job started");
    assert_eq!(bed.jobs.started.get(), 0);
}

/// A built case the oracle does not hold is a finding of a dry run, and in
/// a paid round an excluded case.
#[test]
fn a_built_case_that_is_not_calibrated() {
    for dry in [false, true] {
        let bed = Bed::new(&[CART, BASKET]);
        bed.roots.judges.fixed.borrow_mut().pop();
        let ran = if dry { bed.dry() } else { bed.paid() };
        let code = if dry { EXIT_FAILED } else { EXIT_OK };
        assert_eq!(ran.code, code, "{}", ran.stdout);
        ran.line("bench: 1 built case not calibrated");
        assert!(ran.stdout.contains("1 calibrated case, 150000 of 450000"));
        assert_eq!(bed.jobs.started.get(), if dry { 0 } else { 4 });
    }
}

#[test]
fn a_refused_repository_is_told_before_anything_runs() {
    for rule in [CaseRepoRule::Clone, CaseRepoRule::Partial] {
        let mut bed = Bed::new(&[CART, BASKET]);
        bed.w.refuses = Some((BASKET.repo, rule));
        let ran = bed.paid();
        assert_eq!(ran.code, EXIT_CONFIG);
        assert_eq!(
            ran.stdout,
            format!("bench: case 2 of 2: refused: repository: {}\n", rule.name())
        );
        assert_eq!(bed.fetches(), 0);
        assert!(bed.stores.agents().is_empty());
    }
}

/// The rule is asked again before each fetch, so a repository that turns
/// into one of this project's after the start is not fetched.
#[test]
fn a_repository_refused_in_a_round_ends_it() {
    let mut bed = Bed::new(&[CART]);
    // The first call is the check before the start.
    bed.refuse_from = Some(2);
    let ran = bed.paid();
    assert_eq!(ran.code, EXIT_FAILED, "{}", ran.stdout);
    ran.line(&format!(
        "bench: oracle: case 1: repository refused: {}",
        CaseRepoRule::Clone.name()
    ));
    ran.line("bench: oracle: case 1: the round failed: git");
    assert_eq!((bed.fetches(), bed.jobs.started.get()), (0, 0));
    bed.assert_nothing_left("a refused repository");
}

/// So whichever fetch it is, of any case and any round, the run fails and
/// names the refusal.
#[test]
fn a_repository_refused_at_any_fetch_fails_the_run() {
    let clean = Bed::new(&[CART, BASKET]);
    assert_eq!(clean.paid().code, EXIT_OK);
    let calls = clean.w.judged.borrow().len();
    // Two calls are the check before the start; both rounds fetch both.
    assert!(calls >= 6, "{calls} calls of the rule");
    let mut noted = BTreeSet::new();
    for call in 3..=calls {
        let mut bed = Bed::new(&[CART, BASKET]);
        bed.refuse_from = Some(call);
        let ran = bed.paid();
        let told = ran.stdout.contains("repository refused: ");
        assert!(told, "call {call} of {calls}: {}", ran.stdout);
        // Rates that stand beside a refusal are told to be no measurement.
        for name in ["oracle", "decoy", "questions", "measured"] {
            let refused = ran.stdout.lines().any(|l| {
                l.starts_with(&format!("bench: {name}: case ")) && l.contains("repository refused")
            });
            let beside = refused && ran.agents().contains(&name);
            let note =
                format!("bench: {name}: a repository was refused: the aggregate is no measurement");
            assert_eq!(ran.has(&note), beside, "call {call}: {}", ran.stdout);
            if beside {
                noted.insert(name);
            }
        }
        assert_eq!(ran.code, EXIT_FAILED, "call {call} of {calls}");
        assert!(bed.fetches() < clean.fetches(), "call {call} of {calls}");
        bed.assert_nothing_left("a refused repository");
    }
    assert!(noted.contains("measured"), "{noted:?}");
}

/// The published lines of two sets that differ in every value are the same
/// ones, so they say nothing about a case.
#[test]
fn two_case_sets_print_the_same_rounds() {
    let one = Bed::new(&[CART, BASKET]).paid();
    let other = Bed::new(&[FLEET, FERRY]).paid();
    assert_eq!(one.code, EXIT_OK, "{}", one.stdout);
    assert_eq!(one.stdout, other.stdout);
}

/// The agents of a measured round never take a control's answers: those
/// are the hidden ones.
#[test]
fn a_measured_rig_takes_no_controls_answers() {
    let bed = Bed::new(&[CART]);
    let case = bed.w.cases.inner.read(&CART.id()).expect("a case");
    let answers = oracle_answers(&*bed.w.gits.git, &case).expect("answers");
    let (log, _) = Lines::log();
    let store = bed.stores.open(RoundAgent::Measured).expect("a store");
    let ports = MeasuredPorts {
        jobs: &bed.jobs,
        host: &bed.host,
        pods: Rc::new(FakePods {
            replica: Rc::clone(&bed.w.replica),
            f: Rc::clone(&bed.w.f),
        }),
        pod_ids: Rc::new(SequentialIds::new()),
        extra: AgentExtra {
            memory_bytes: 1,
            processes: 1,
        },
    };
    let agents = RoundAgents::new(
        &ports,
        &*bed.w.gits.git,
        &bed.w.sessions,
        store.evidence(),
        &log,
        MODEL,
    );
    let base = case.built.as_ref().expect("built").base.clone();
    let refused = agents.agent(
        &CaseView::of(&case),
        &base,
        &PreparedId::new(String::from("prepared")),
        Some(answers),
    );
    assert_eq!(
        refused.err().map(|failure| failure.origin),
        Some(FaultOrigin::Host)
    );
    assert_eq!(bed.host.calls.get(), 0);
}

/// The exit code of a round of [`CART`] and [`BASKET`] in which one of
/// `calls` fails, for each of them.
fn codes_of_a_fault(calls: &[&'static str]) -> Vec<u8> {
    /// Where in a case a call falls.
    #[derive(Clone, Copy, PartialEq)]
    enum At {
        /// Before the first round: the cases are only checked.
        Start,
        /// Its commits are fetched and its hidden files are made.
        Preparing,
        /// Its rig opens: tried again after the last case.
        Rig,
        /// Its run, and the scoring after it.
        Run,
    }
    let mut at = At::Start;
    let mut fetches = 0;
    let mut codes = Vec::new();
    for (i, call) in calls.iter().copied().enumerate() {
        match call {
            "stores.open" => at = At::Preparing,
            "roots.open" => (at, fetches) = (At::Preparing, 0),
            "git.fetch_base" => {
                fetches += 1;
                // The base and the fixed commit, then the rig's own.
                if fetches == 3 {
                    at = At::Rig;
                }
            }
            "events.create" => at = At::Run,
            _ => {}
        }
        codes.push(match call {
            "cases.read" if at == At::Start => EXIT_CONFIG,
            // The round ends, or a private file or a clean end is missing.
            "cases.read" | "stores.open" | "stores.record" | "roots.open" | "roots.remove"
            | "events.create" | "events.append" | "egress.finish" | "replica.release" => {
                EXIT_FAILED
            }
            _ if at == At::Preparing && call.starts_with("git.") => EXIT_FAILED,
            // A job ends before a model answered it.
            "egress.open" if at == At::Run => EXIT_FAILED,
            "jobs.agent"
            | "pods.open_agent"
            | "pods.agent_environment"
            | "replica.open"
            | "replica.sandbox"
            | "replica.close" => EXIT_FAILED,
            // The transcript of a job, which leaves no record without it.
            "evidence.put" if calls[i - 1] == "replica.close" => EXIT_FAILED,
            // A rig that opens at its second try, or a failure of the
            // runner's own once a model or a control answered: the case is
            // a miss (ADR-100, D8), or it is not calibrated and not run.
            "agent.job" | "egress.open" | "events.load" | "evidence.get" | "evidence.put"
            | "host.case_pod" | "replica.egress" | "replica.prepare" | "replica.suites" => EXIT_OK,
            _ if call.starts_with("git.") || call.starts_with("verifier.") => EXIT_OK,
            _ => panic!("no exit code for a fault at {call}"),
        });
    }
    codes
}

/// Whatever port call fails: the exit code is the pinned one, nothing is
/// left, no hidden value is printed (checked in every run), nothing is paid for once an earlier stage
/// failed, and what could not be cleaned up is counted and fails the run.
#[test]
fn bench_fault_at_every_port_call_leaves_nothing() {
    let clean = Bed::new(&[CART, BASKET]);
    assert_eq!(clean.paid().code, EXIT_OK);
    let calls = clean.w.f.calls.borrow().clone();
    for call in [
        "agent.job",
        "cases.read",
        "egress.finish",
        "egress.open",
        "events.append",
        "events.create",
        "events.load",
        "evidence.put",
        "git.fetch_base",
        "host.case_pod",
        "jobs.agent",
        "pods.agent_environment",
        "pods.open_agent",
        "replica.prepare",
        "replica.release",
        "replica.suites",
        "roots.open",
        "roots.remove",
        "stores.open",
        "stores.record",
        "verifier.check_reproduction",
        "verifier.verify_citations",
        "verifier.verify_fix",
    ] {
        assert!(calls.contains(&call), "no {call}: {calls:?}");
    }
    assert!(!calls.contains(&"git.push"), "a round pushed");
    println!(
        "{} fallible port calls in a round of two cases",
        calls.len()
    );
    let codes = codes_of_a_fault(&calls);
    for at in 1..=calls.len() {
        let bed = Bed::new(&[CART, BASKET]);
        bed.w.f.at.set(at);
        let ran = bed.paid();
        let call = calls[at - 1];
        let what = format!("fault at call {at} ({call})");
        assert_eq!(bed.w.f.calls.borrow()[at - 1], call, "{what}");
        bed.assert_nothing_left(&what);
        assert_eq!(ran.code, codes[at - 1], "{what}: {}", ran.stdout);
        if ran.code == EXIT_CONFIG {
            assert_eq!(call, "cases.read", "{what}");
            assert!(bed.stores.agents().is_empty(), "{what}");
            continue;
        }
        assert_eq!(ran.stdout.lines().last(), Some(PRIVATE), "{what}");
        if ran.code == EXIT_OK {
            assert!(ran.agents().contains(&"measured"), "{what}: {}", ran.stdout);
        }
        if ran.stdout.contains("no paid job started") {
            assert_eq!(bed.jobs.started.get(), 0, "{what}");
        }
        if ["egress.finish", "replica.release", "roots.remove"].contains(&call) {
            assert!(
                ran.stdout.contains(": left behind: 1\n"),
                "{what}: {}",
                ran.stdout
            );
        }
    }
}
