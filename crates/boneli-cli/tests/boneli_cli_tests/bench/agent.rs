//! The scripted agents of the rounds and what they were asked: every
//! request is kept, split by who wrote what, and searched for the hidden
//! values of its case.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use boneli_agent_claude_code::{BINARY_PROGRAM, BinaryLayer, JobKind, JobRecord, ModelUsage};
use boneli_app::{
    Agent, CaseView, Cases, ContainerName, Evidence, FixRequest, Git, JobFailure, LayerRef,
    Refusals, ReproductionRequest, RigFailure, RootCauseReport, RootCauseRequest, TriageReport,
    TriageRequest, Written,
};
use boneli_cli::bench::agent::{CasePod, MeasuredHost, MeasuredJobs};
use boneli_cli::debug::agent::{JobAgent, JobAgents, JobSession};
use boneli_domain::CommitSha;
use boneli_memory::{AgentRequest, AgentScript, MemoryAgent, Response};

/// The script of a measured agent on a case and its base.
pub(crate) type Measured<'m> = dyn Fn(&CaseView, &CommitSha) -> AgentScript + 'm;

/// One case's measured agent: the case it ran on, what it was scripted to
/// write and what it was asked.
pub(crate) struct AgentRun {
    pub(crate) case: String,
    pub(crate) wrote: Wrote,
    agent: MemoryAgent,
}

/// The measured round's agents in place of claude: `measured`'s script per
/// case, and per job a record that names `model`. Each case's agent is kept
/// for the checks. No job opens a pod.
pub(crate) struct Scripted<'m> {
    model: &'m str,
    cases: &'m dyn Cases,
    measured: &'m Measured<'m>,
    runs: RefCell<Vec<Rc<AgentRun>>>,
}

impl<'m> Scripted<'m> {
    pub(crate) fn new(
        model: &'m str,
        cases: &'m dyn Cases,
        measured: &'m Measured<'m>,
    ) -> Scripted<'m> {
        Scripted {
            model,
            cases,
            measured,
            runs: RefCell::new(Vec::new()),
        }
    }

    /// Every agent made so far, in the order of its case's run.
    pub(crate) fn runs(&self) -> Vec<Rc<AgentRun>> {
        self.runs.borrow().clone()
    }
}

impl MeasuredHost for Scripted<'_> {
    fn case_pod(&self, view: &CaseView) -> Result<CasePod, RigFailure> {
        let id = view.visible().id();
        let base = self
            .cases
            .read(id)
            .ok()
            .and_then(|case| case.built)
            .map(|built| built.base)
            .expect("a built case");
        let script = (self.measured)(view, &base);
        self.runs.borrow_mut().push(Rc::new(AgentRun {
            case: id.as_str().to_owned(),
            wrote: Wrote::of(&script),
            agent: MemoryAgent::new(script),
        }));
        Ok(CasePod {
            first: ContainerName::parse("app").expect("a container name"),
            image_env: Vec::new(),
            binary: BinaryLayer {
                layer: LayerRef::new(String::from("claude")),
                program: String::from(BINARY_PROGRAM),
            },
        })
    }
}

impl MeasuredJobs for Scripted<'_> {
    fn agents<'s>(
        &'s self,
        _git: &'s dyn Git,
        _evidence: &'s dyn Evidence,
    ) -> Box<dyn JobAgents + 's> {
        Box::new(Jobs {
            model: self.model,
            runs: &self.runs,
        })
    }
}

struct Jobs<'a> {
    model: &'a str,
    runs: &'a RefCell<Vec<Rc<AgentRun>>>,
}

impl JobAgents for Jobs<'_> {
    fn agent<'s>(&'s self, _session: JobSession<'_>) -> Result<Box<dyn JobAgent + 's>, String> {
        let run = self.runs.borrow().last().map(Rc::clone);
        Ok(Box::new(Job {
            run: run.ok_or("a job before its case's pod")?,
            model: self.model,
            records: RefCell::new(Vec::new()),
        }))
    }
}

/// One job on the case's agent, with claude's record of it.
struct Job<'a> {
    run: Rc<AgentRun>,
    model: &'a str,
    records: RefCell<Vec<JobRecord>>,
}

impl Job<'_> {
    fn answered(&self, job: JobKind) -> &MemoryAgent {
        self.records.borrow_mut().push(JobRecord {
            job,
            playbook_id: String::from("scripted"),
            playbook_version: "a".repeat(64),
            transcript: None,
            status: String::from("success"),
            charged_micro_usd: 10,
            cost_known: true,
            subtype: None,
            num_turns: Some(1),
            model_usage: vec![ModelUsage {
                model: self.model.to_owned(),
                input_tokens: Some(1),
                output_tokens: Some(1),
                cache_read_input_tokens: None,
                cache_creation_input_tokens: None,
                web_search_requests: None,
                cost_usd: None,
                cost_basis: None,
            }],
            model_answered: true,
            api_error_status: None,
            permission_denials: 0,
            refusals: Refusals::none(),
            max_line_values: 0,
            playbook_lines_withheld: 0,
        });
        &self.run.agent
    }
}

impl Agent for Job<'_> {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.answered(JobKind::Triage).triage(request)
    }

    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        self.answered(JobKind::Reproduction)
            .write_reproduction(request)
    }

    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        self.answered(JobKind::RootCause)
            .analyze_root_cause(request)
    }

    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.answered(JobKind::Fix).write_fix(request)
    }
}

impl JobAgent for Job<'_> {
    fn records(&self) -> Vec<JobRecord> {
        self.records.borrow().clone()
    }
}

/// Asserts that no request any agent received holds a hidden value of its
/// case in a field the runner wrote, that every ticket key is neutral,
/// and that what a request carries back of the agent's own answers is
/// byte for byte what the agent wrote ([`leak`]).
pub(crate) fn requests_hold_nothing_hidden(
    runs: &[Rc<AgentRun>],
    hidden: &BTreeMap<String, Vec<Vec<u8>>>,
) {
    let mut requests = 0;
    for run in runs {
        let values = hidden.get(&run.case).expect("a known case");
        for received in run.agent.requests() {
            requests += 1;
            if let Some(why) = leak(&request(&received), values, &run.wrote) {
                panic!("{}: {why}", run.case);
            }
        }
    }
    assert!(requests > 0, "no request was checked");
}

/// One request an agent received, split by who wrote what, every part as
/// the bytes the agent got (no `Debug` form, which escapes `"`, `\\`, tab
/// and line breaks and so would hide a value holding one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Request {
    /// The job: `triage`, `reproduction`, `root cause` or `fix`.
    pub(crate) job: &'static str,
    /// What the runner wrote, field by field: the ticket's key, title and
    /// body, the base's id and, for a triage after questions, the previous
    /// run's id, its outcome and each question it asked, which the runner
    /// hands back.
    pub(crate) runner: Vec<(&'static str, Vec<u8>)>,
    /// What the request carries back of the agent's own earlier answers:
    /// the test, then the analysis.
    pub(crate) echoed: Vec<(&'static str, Vec<u8>)>,
}

/// The ticket and base fields of a request, as the agent got them.
fn runner_fields(ticket: &boneli_domain::Ticket, base: &CommitSha) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("key", ticket.key.as_bytes().to_vec()),
        ("title", ticket.title.as_bytes().to_vec()),
        ("body", ticket.body.as_bytes().to_vec()),
        ("base", base.as_str().as_bytes().to_vec()),
    ]
}

/// The parts of one recorded request, split as [`Request`] says. A
/// triage after questions also carries the previous run's id and its
/// outcome: the questions comment's reference, raw, for the
/// `NeedsInformation` outcome the port always hands over, and the
/// outcome's `Debug` form for any other.
pub(crate) fn request(r: &AgentRequest) -> Request {
    match r {
        AgentRequest::Triage(q) => {
            let mut runner = runner_fields(&q.ticket, &q.base);
            if let Some(previous) = &q.previous {
                runner.push(("previous run", previous.run.as_str().as_bytes().to_vec()));
                let outcome = match &previous.outcome {
                    boneli_domain::Outcome::NeedsInformation { comment } => {
                        comment.as_bytes().to_vec()
                    }
                    other => format!("{other:?}").into_bytes(),
                };
                runner.push(("previous outcome", outcome));
                runner.extend(
                    previous
                        .questions
                        .iter()
                        .map(|t| ("question", t.as_bytes().to_vec())),
                );
            }
            Request {
                job: "triage",
                runner,
                echoed: Vec::new(),
            }
        }
        AgentRequest::WriteReproduction(q) => Request {
            job: "reproduction",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: Vec::new(),
        },
        AgentRequest::AnalyzeRootCause(q) => Request {
            job: "root cause",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: vec![("test", q.test.clone())],
        },
        AgentRequest::WriteFix(q) => Request {
            job: "fix",
            runner: runner_fields(&q.ticket, &q.base),
            echoed: vec![("test", q.test.clone()), ("analysis", q.analysis.clone())],
        },
    }
}

/// What a rig's agent was scripted to write: its first test and first
/// analysis, empty when it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wrote {
    pub(crate) test: Vec<u8>,
    pub(crate) analysis: Vec<u8>,
}

impl Wrote {
    pub(crate) fn of(script: &AgentScript) -> Wrote {
        let test = script
            .write_reproduction
            .iter()
            .find_map(|r| match r {
                Response::Answer(w) => Some(w.content.clone()),
                Response::Fail(_) => None,
            })
            .unwrap_or_default();
        let analysis = script
            .analyze_root_cause
            .iter()
            .find_map(|r| match r {
                Response::Answer(a) => Some(a.analysis.clone()),
                Response::Fail(_) => None,
            })
            .unwrap_or_default();
        Wrote { test, analysis }
    }
}

/// The first way `request` breaks the hidden part, or `None`: a hidden
/// value in any field the runner wrote, searched in the raw bytes at any
/// length (an empty value is skipped), a ticket key that is not neutral
/// (`CASE-<n>`), or an echoed part that is not byte for byte what the
/// agent wrote (`wrote`), so the runner can hand back nothing but the
/// agent's own text. The text names the field and the job, never the
/// value.
pub(crate) fn leak(request: &Request, hidden: &[Vec<u8>], wrote: &Wrote) -> Option<String> {
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for (field, bytes) in &request.runner {
        if let Some(i) = hidden.iter().position(|v| !v.is_empty() && holds(bytes, v)) {
            return Some(format!(
                "the {} request's {field} holds hidden value {i}",
                request.job
            ));
        }
    }
    let key = request
        .runner
        .iter()
        .find(|(f, _)| *f == "key")
        .map(|(_, b)| b.as_slice());
    let neutral = key
        .and_then(|k| k.strip_prefix(b"CASE-"))
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit));
    if !neutral {
        return Some(format!("the {} request's key is not neutral", request.job));
    }
    for (part, bytes) in &request.echoed {
        let own: &[u8] = match *part {
            "test" => &wrote.test,
            "analysis" => &wrote.analysis,
            _ => &[],
        };
        if bytes.as_slice() != own {
            return Some(format!(
                "the {} request's {part} is not what the agent wrote",
                request.job
            ));
        }
    }
    None
}

/// The leak scan reads the bytes the agent got: a hidden value holding
/// `"`, `\` or a tab, which the `Debug` form escapes, and a short one;
/// what a request hands back of the agent's answers must be byte for byte
/// what it wrote (finding 5 of review run 1).
#[test]
fn leak_scan_reads_raw_bytes_and_compares_echoes() {
    let hidden: Vec<Vec<u8>> = vec![
        b"say \"no\"".to_vec(),
        b"a\\b".to_vec(),
        b"x\ty".to_vec(),
        b"weekly: 250,".to_vec(),
        Vec::new(),
    ];
    let wrote = Wrote {
        test: b"the agent's test\n".to_vec(),
        analysis: b"the agent's analysis".to_vec(),
    };
    let clean = Request {
        job: "fix",
        runner: vec![
            ("key", b"CASE-1".to_vec()),
            ("title", b"A total is short".to_vec()),
            ("body", b"The total misses an amount.".to_vec()),
            ("base", b"1234567890abcdef".to_vec()),
        ],
        echoed: vec![
            ("test", wrote.test.clone()),
            ("analysis", wrote.analysis.clone()),
        ],
    };
    assert_eq!(leak(&clean, &hidden, &wrote), None);
    for (i, value) in hidden.iter().enumerate().take(4) {
        for field in [1, 2] {
            let mut planted = clean.clone();
            planted.runner[field].1 = [b"before ".as_slice(), value, b" after"].concat();
            assert_eq!(
                leak(&planted, &hidden, &wrote),
                Some(format!(
                    "the fix request's {} holds hidden value {i}",
                    planted.runner[field].0
                ))
            );
        }
        if i < 3 {
            // What the `Debug` form shows of it holds no such run.
            let shown = format!("{:?}", String::from_utf8_lossy(value));
            assert!(!shown.contains(&*String::from_utf8_lossy(value)));
        }
    }
    let mut question = clean.clone();
    question
        .runner
        .push(("question", b"is weekly: 250, right?".to_vec()));
    assert!(leak(&question, &hidden, &wrote).is_some());
    for (part, k) in [("test", 0), ("analysis", 1)] {
        let mut echoed = clean.clone();
        echoed.echoed[k].1.extend_from_slice(b"weekly: 250,");
        assert_eq!(
            leak(&echoed, &hidden, &wrote),
            Some(format!(
                "the fix request's {part} is not what the agent wrote"
            ))
        );
        let mut shorter = clean.clone();
        shorter.echoed[k].1.pop();
        assert!(leak(&shorter, &hidden, &wrote).is_some(), "{part} cut");
        // Same length, one byte changed.
        let mut changed = clean.clone();
        changed.echoed[k].1[0] ^= 0x20;
        assert_eq!(changed.echoed[k].1.len(), clean.echoed[k].1.len());
        assert!(leak(&changed, &hidden, &wrote).is_some(), "{part} changed");
    }
    for key in [
        b"CASE-".as_slice(),
        b"CASE-1a",
        b"case-0001",
        b"CASE-1 ",
        b"",
    ] {
        let mut keyed = clean.clone();
        keyed.runner[0].1 = key.to_vec();
        assert_eq!(
            leak(&keyed, &hidden, &wrote),
            Some(String::from("the fix request's key is not neutral")),
            "{key:?}"
        );
    }
    let mut keyless = clean.clone();
    keyless.runner.remove(0);
    assert!(leak(&keyless, &hidden, &wrote).is_some());
}

/// A triage after questions: the previous run's id, its outcome's
/// reference and each question are scanned as the runner hands them back
/// (finding 2 of review run 2).
#[test]
fn a_triage_after_questions_is_scanned() {
    let ticket = boneli_domain::Ticket {
        source: boneli_domain::TicketSource::GitHub,
        key: String::from("CASE-1"),
        title: String::from("A total is short"),
        body: String::from("The total misses an amount."),
    };
    let base = CommitSha::parse("1234567890abcdef1234567890abcdef12345678").expect("a sha");
    let triage = AgentRequest::Triage(TriageRequest {
        ticket,
        base,
        previous: Some(boneli_app::PreviousTriage {
            run: boneli_domain::RunId::new(String::from("run-7")),
            outcome: boneli_domain::Outcome::NeedsInformation {
                comment: String::from("comment-3"),
            },
            questions: vec![String::from("Which \"total\"?"), String::from("a\tb")],
        }),
    });
    let recorded = request(&triage);
    let field = |name: &str| -> Vec<Vec<u8>> {
        recorded
            .runner
            .iter()
            .filter(|(f, _)| *f == name)
            .map(|(_, b)| b.clone())
            .collect()
    };
    assert_eq!(
        field("question"),
        [b"Which \"total\"?".to_vec(), b"a\tb".to_vec()]
    );
    assert_eq!(field("previous run"), [b"run-7".to_vec()]);
    assert_eq!(field("previous outcome"), [b"comment-3".to_vec()]);
    let wrote = Wrote::default();
    assert_eq!(leak(&recorded, &[b"elsewhere".to_vec()], &wrote), None);
    for (hidden, name) in [
        (b"\"total\"".as_slice(), "question"),
        (b"a\tb", "question"),
        (b"run-7", "previous run"),
        (b"comment-3", "previous outcome"),
    ] {
        assert_eq!(
            leak(&recorded, &[hidden.to_vec()], &wrote),
            Some(format!("the triage request's {name} holds hidden value 0")),
            "{name}"
        );
    }
}
