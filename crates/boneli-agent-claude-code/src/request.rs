//! The request file, `/tmp/boneli/request.json`: what one job is asked,
//! as deterministic JSON (ADR-008; ADR-053, D2).
//!
//! The ticket is reporter-controlled text, so it goes into this file and
//! never into argv. The members, always all present and in this order:
//!
//! - `format`: `"boneli-agent-request 1"`;
//! - `job`: `triage`, `write_reproduction`, `analyze_root_cause` or
//!   `write_fix`;
//! - `ticket`: `{"source", "key", "title", "body"}`, `source` one of
//!   `github`, `gitlab`, `jira`, `sentry`;
//! - `base`: the base commit;
//! - `previous_questions`: what the previous run of the ticket asked, for a
//!   triage after the reporter's answer, else `[]`;
//! - `test_paths`: the files the reproduction test touches, for root cause
//!   and fix, else `[]`;
//! - `analysis`: the root-cause analysis for the fix, else `null`.
//!
//! The environment job (ADR-072, D11) has a request of its own,
//! [`environment_request_json`], at the same path: its members, always all
//! present and in this order:
//!
//! - `format`: `"boneli-environment-request 1"`;
//! - `job`: `propose_environment`;
//! - `repository`: the repository's location, as the runner fetched it;
//! - `commit`: the commit the configuration is for;
//! - `attempt`: this attempt, from 1;
//! - `policy`: what an agent's configuration may name (ADR-072, D3):
//!   `{"platform", "egress": ["host:443"], "images": [{"image", "digest"}],
//!   "max_pod": {"memory_bytes", "processes", "cpu_millis",
//!   "workspace_bytes", "workspace_inodes", "tmp_bytes", "shm_bytes"},
//!   "max_command": {"wall_ms", "output_bytes"}}`;
//! - `runners`: the runners a suite plan may name;
//! - `previous`: every earlier attempt, in order, as the build hands it
//!   over (the counted runs' details already replaced by one sentence,
//!   ADR-072 D13): `{"attempt", "step", "rule", "suite", "detail",
//!   "passed": [{"suite", "passed"}], "refused_hosts": ["host:port"],
//!   "refused_hosts_left_out"}`. `step` is the trial step that refused it
//!   (`check`, `prepare`, `open`, `integrity`, `baseline`, `planted`) and
//!   `rule` is `null`, or `step` is `null` and `rule` the judge's rule
//!   (`repeat`, `integrity`, `baseline_surfaces`,
//!   `baseline_sees_unhandled`, `single_surfaces`, `routing`, `counted`,
//!   and J11's `guard_control`, `guard_todo`, `guard_worker`,
//!   `guard_crawler`, `guard_crash`, `guard_idle`, `guard_late`,
//!   `guard_restart`, `guard_link`, ADR-105),
//!   with `suite` the suite it failed on or `null`; `detail` is cut in
//!   the middle to [`MAX_FEEDBACK_DETAIL_BYTES`];
//! - `last_config`: the previous attempt's configuration as it was
//!   proposed, `null` on attempt 1.
//!
//! The configuration an attempt was stored under (its evidence reference)
//! is not in the request: `last_config` carries the one the agent needs.
//!
//! The probe job (ADR-115, D1) has a request of its own,
//! [`guess_request_json`], at the same path, with exactly these members in
//! this order:
//!
//! - `format`: `"boneli-guess-request 1"`;
//! - `job`: `guess_paths`;
//! - `ticket`: `{"source", "key", "title", "body"}`, as above.
//!
//! No repository, no commit, nothing else: the model's answer can come
//! only from the ticket and from what it remembers.

use std::fmt;

use boneli_app::build_bounds::cap_middle;
use boneli_app::{EnvironmentRequest, GuessRequest, RepoUrl};
use boneli_domain::{
    AttemptFeedback, AttemptRefusal, CommitSha, GuardRule, JudgeRule, Ticket, TicketSource,
    TrialStep,
};
use boneli_json::{Object, Value};

use crate::invocation::JobKind;

/// The request file's format tag.
pub const REQUEST_FORMAT: &str = "boneli-agent-request 1";

/// The environment job's request format tag (ADR-072, D11).
pub const ENVIRONMENT_REQUEST_FORMAT: &str = "boneli-environment-request 1";

/// The probe job's request format tag (ADR-115, D1).
pub const GUESS_REQUEST_FORMAT: &str = "boneli-guess-request 1";

/// The longest feedback detail a request carries, in bytes (ADR-072, D6
/// and D11). A longer one is cut in the middle by
/// `boneli_app::build_bounds::cap_middle`, so its head (the step and how
/// it ended) and its end (the last output lines, the refused calls) stay:
/// a step's detail holds the last 4,096 bytes of its output escaped, up to
/// four times that, and what the agent needs is at both ends.
pub const MAX_FEEDBACK_DETAIL_BYTES: usize = 8_192;

/// What one job is asked.
#[derive(Clone, Copy, Debug)]
pub struct JobRequest<'a> {
    /// The job.
    pub job: JobKind,
    /// The bug report.
    pub ticket: &'a Ticket,
    /// The base commit.
    pub base: &'a CommitSha,
    /// The previous run's questions.
    pub previous_questions: &'a [String],
    /// The paths the reproduction test touches.
    pub test_paths: &'a [String],
    /// The analysis, as the port carries it: bytes, which must be UTF-8.
    pub analysis: Option<&'a [u8]>,
}

/// Why no request file was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestProblem {
    /// The analysis is not UTF-8.
    AnalysisNotUtf8 {
        /// The offset of its first invalid byte.
        offset: usize,
    },
    /// The last configuration is not UTF-8.
    LastConfigNotUtf8 {
        /// The offset of its first invalid byte.
        offset: usize,
    },
}

impl fmt::Display for RequestProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestProblem::AnalysisNotUtf8 { offset } => {
                write!(f, "the analysis is not UTF-8 at byte {offset}")
            }
            RequestProblem::LastConfigNotUtf8 { offset } => {
                write!(f, "the last configuration is not UTF-8 at byte {offset}")
            }
        }
    }
}

/// The request file of `request`: compact JSON in the member order of the
/// module docs. The same request gives the same bytes.
pub fn request_json(request: &JobRequest<'_>) -> Result<String, RequestProblem> {
    let analysis = match request.analysis {
        None => Value::Null,
        Some(bytes) => Value::String(
            std::str::from_utf8(bytes)
                .map_err(|e| RequestProblem::AnalysisNotUtf8 {
                    offset: e.valid_up_to(),
                })?
                .to_owned(),
        ),
    };
    let ticket_object = ticket_value(request.ticket);
    let strings = |items: &[String]| -> Value {
        Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
    };
    let mut object = Object::with_capacity(7);
    object.insert("format", REQUEST_FORMAT);
    object.insert("job", request.job.as_str());
    object.insert("ticket", ticket_object);
    object.insert("base", request.base.as_str());
    object.insert("previous_questions", strings(request.previous_questions));
    object.insert("test_paths", strings(request.test_paths));
    object.insert("analysis", analysis);
    // Depth 3: within what the serializer accepts, so it cannot fail.
    match boneli_json::to_string(&Value::Object(object)) {
        Ok(text) => Ok(text),
        Err(_) => unreachable!("a request nests 3 deep"),
    }
}

/// The ticket as both requests give it: `source`, `key`, `title`, `body`.
fn ticket_value(ticket: &Ticket) -> Object {
    let mut object = Object::with_capacity(4);
    object.insert("source", source_name(ticket.source));
    object.insert("key", ticket.key.as_str());
    object.insert("title", ticket.title.as_str());
    object.insert("body", ticket.body.as_str());
    object
}

/// The probe job's request file (ADR-115, D1): compact JSON of exactly
/// `format`, `job` and `ticket`, in that order. The same request gives the
/// same bytes, and it holds nothing but the ticket the request carries.
pub fn guess_request_json(request: &GuessRequest) -> String {
    let mut object = Object::with_capacity(3);
    object.insert("format", GUESS_REQUEST_FORMAT);
    object.insert("job", JobKind::GuessPaths.as_str());
    object.insert("ticket", ticket_value(&request.ticket));
    // Depth 2: within what the serializer accepts, so it cannot fail.
    match boneli_json::to_string(&Value::Object(object)) {
        Ok(text) => text,
        Err(_) => unreachable!("a guess request nests 2 deep"),
    }
}

/// The environment job's request file for `repo`: compact JSON in the
/// member order of the module docs. The same request gives the same bytes.
pub fn environment_request_json(
    repo: &RepoUrl,
    request: &EnvironmentRequest,
) -> Result<String, RequestProblem> {
    let last_config = match &request.last_config {
        None => Value::Null,
        Some(bytes) => Value::String(
            std::str::from_utf8(bytes)
                .map_err(|e| RequestProblem::LastConfigNotUtf8 {
                    offset: e.valid_up_to(),
                })?
                .to_owned(),
        ),
    };
    let strings = |items: &[String]| -> Value {
        Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
    };
    let policy = &request.policy;
    let images = policy
        .images
        .iter()
        .map(|i| {
            let mut image = Object::with_capacity(2);
            image.insert("image", i.image.as_str());
            image.insert("digest", i.digest.as_str());
            Value::Object(image)
        })
        .collect();
    let pod = &policy.max_pod;
    let mut max_pod = Object::with_capacity(7);
    max_pod.insert("memory_bytes", pod.memory_bytes);
    max_pod.insert("processes", u64::from(pod.processes));
    max_pod.insert("cpu_millis", u64::from(pod.cpu_millis));
    max_pod.insert("workspace_bytes", pod.workspace_bytes);
    max_pod.insert("workspace_inodes", pod.workspace_inodes);
    max_pod.insert("tmp_bytes", pod.tmp_bytes);
    max_pod.insert("shm_bytes", pod.shm_bytes);
    let mut max_command = Object::with_capacity(2);
    max_command.insert("wall_ms", policy.max_command.wall_ms);
    max_command.insert("output_bytes", policy.max_command.output_bytes);
    let mut policy_object = Object::with_capacity(5);
    policy_object.insert("platform", policy.platform.as_str());
    policy_object.insert("egress", strings(&policy.egress));
    policy_object.insert("images", Value::Array(images));
    policy_object.insert("max_pod", max_pod);
    policy_object.insert("max_command", max_command);
    let previous = request.previous.iter().map(feedback_value).collect();
    let mut object = Object::with_capacity(9);
    object.insert("format", ENVIRONMENT_REQUEST_FORMAT);
    object.insert("job", JobKind::Environment.as_str());
    object.insert("repository", repo.as_str());
    object.insert("commit", request.commit.as_str());
    object.insert("attempt", u64::from(request.attempt));
    object.insert("policy", policy_object);
    object.insert("runners", strings(&request.runners));
    object.insert("previous", Value::Array(previous));
    object.insert("last_config", last_config);
    // Depth 4 (`previous[].passed[]`): within what the serializer
    // accepts, so it cannot fail.
    match boneli_json::to_string(&Value::Object(object)) {
        Ok(text) => Ok(text),
        Err(_) => unreachable!("an environment request nests 4 deep"),
    }
}

/// One earlier attempt as the request gives it: the members the build
/// handed over, in the order of the module docs, the detail cut in the
/// middle to [`MAX_FEEDBACK_DETAIL_BYTES`]. The attempt's evidence reference is left
/// out.
fn feedback_value(feedback: &AttemptFeedback) -> Value {
    let (step, rule, suite, detail) = match &feedback.refusal {
        AttemptRefusal::Step { step, detail } => (
            Value::from(step_name(*step)),
            Value::Null,
            Value::Null,
            detail,
        ),
        AttemptRefusal::Unsound(unsound) => (
            Value::Null,
            Value::from(rule_name(unsound.rule)),
            unsound.suite.clone().map_or(Value::Null, Value::String),
            &unsound.detail,
        ),
    };
    let passed = feedback
        .passed
        .iter()
        .map(|(suite, n)| {
            let mut entry = Object::with_capacity(2);
            entry.insert("suite", suite.as_str());
            entry.insert("passed", *n);
            Value::Object(entry)
        })
        .collect();
    let mut object = Object::with_capacity(8);
    object.insert("attempt", u64::from(feedback.attempt));
    object.insert("step", step);
    object.insert("rule", rule);
    object.insert("suite", suite);
    object.insert(
        "detail",
        cap_middle(detail.clone(), MAX_FEEDBACK_DETAIL_BYTES),
    );
    object.insert("passed", Value::Array(passed));
    object.insert(
        "refused_hosts",
        Value::Array(
            feedback
                .refused_hosts
                .iter()
                .map(|h| Value::String(h.clone()))
                .collect(),
        ),
    );
    object.insert("refused_hosts_left_out", feedback.refused_hosts_left_out);
    Value::Object(object)
}

/// A trial step's name in the request.
fn step_name(step: TrialStep) -> &'static str {
    match step {
        TrialStep::Check => "check",
        TrialStep::Prepare => "prepare",
        TrialStep::Open => "open",
        TrialStep::Integrity => "integrity",
        TrialStep::Baseline => "baseline",
        TrialStep::Planted => "planted",
    }
}

/// A judge rule's name in the request (ADR-072, D7 and D13: J1 to J7;
/// ADR-105: J11's guard rules).
fn rule_name(rule: JudgeRule) -> &'static str {
    match rule {
        JudgeRule::Repeat => "repeat",
        JudgeRule::Integrity => "integrity",
        JudgeRule::BaselineSurfaces => "baseline_surfaces",
        JudgeRule::BaselineSeesUnhandled => "baseline_sees_unhandled",
        JudgeRule::SingleSurfaces => "single_surfaces",
        JudgeRule::Routing => "routing",
        JudgeRule::Counted => "counted",
        JudgeRule::Guard(rule) => match rule {
            GuardRule::Control => "guard_control",
            GuardRule::Todo => "guard_todo",
            GuardRule::Worker => "guard_worker",
            GuardRule::Crawler => "guard_crawler",
            GuardRule::Crash => "guard_crash",
            GuardRule::Idle => "guard_idle",
            GuardRule::Late => "guard_late",
            GuardRule::Restart => "guard_restart",
            GuardRule::Link => "guard_link",
        },
    }
}

fn source_name(source: TicketSource) -> &'static str {
    match source {
        TicketSource::GitHub => "github",
        TicketSource::GitLab => "gitlab",
        TicketSource::Jira => "jira",
        TicketSource::Sentry => "sentry",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(title: &str, body: &str) -> Ticket {
        Ticket {
            source: TicketSource::GitHub,
            key: "acme/app#7".to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
        }
    }

    fn sha() -> CommitSha {
        CommitSha::parse(&"0123456789abcdef".repeat(4)[..40]).expect("sha")
    }

    /// Edge case (plan, `guess_request_json_is_ticket_only`): the probe's
    /// request holds the format, the job and the ticket, nothing else, in
    /// that order; equal requests give equal bytes, a quote and a line
    /// end are escaped, and a character outside ASCII is kept as UTF-8.
    #[test]
    fn guess_request_json_is_ticket_only() {
        let request = GuessRequest {
            ticket: Ticket {
                key: "CASE-1".to_owned(),
                ..ticket("A total \"misses\" one", "Steps:\n1. add\u{00e9}")
            },
        };
        let text = guess_request_json(&request);
        assert_eq!(
            text,
            r#"{"format":"boneli-guess-request 1","job":"guess_paths","ticket":{"source":"github","key":"CASE-1","title":"A total \"misses\" one","body":"Steps:\n1. addé"}}"#
        );
        assert_eq!(guess_request_json(&request.clone()), text);
        let value = boneli_json::parse(
            text.as_bytes(),
            &boneli_json::Limits::new(1 << 16, 8, 64).expect("limits"),
        )
        .expect("JSON");
        let object = value.as_object().expect("an object");
        assert_eq!(
            object.keys().collect::<Vec<_>>(),
            ["format", "job", "ticket"]
        );
        let ticket = value
            .get("ticket")
            .and_then(Value::as_object)
            .expect("ticket");
        assert_eq!(
            ticket.keys().collect::<Vec<_>>(),
            ["source", "key", "title", "body"]
        );
        for absent in ["base", "repository", "commit", "test_paths", "analysis"] {
            assert!(!text.contains(absent), "{absent}");
        }
    }

    #[test]
    fn request_json_is_deterministic_and_complete() {
        let ticket = ticket("Crash on save", "Steps: open, save.");
        let base = sha();
        let questions = vec!["Which browser?".to_owned()];
        let paths = vec!["tests/save.test.js".to_owned()];
        let request = JobRequest {
            job: JobKind::Fix,
            ticket: &ticket,
            base: &base,
            previous_questions: &questions,
            test_paths: &paths,
            analysis: Some("The save handler drops the last byte.".as_bytes()),
        };
        let text = request_json(&request).expect("json");
        assert_eq!(
            text,
            format!(
                r#"{{"format":"boneli-agent-request 1","job":"write_fix","ticket":{{"source":"github","key":"acme/app#7","title":"Crash on save","body":"Steps: open, save."}},"base":"{}","previous_questions":["Which browser?"],"test_paths":["tests/save.test.js"],"analysis":"The save handler drops the last byte."}}"#,
                base.as_str()
            )
        );
        assert_eq!(request_json(&request).expect("again"), text);
        let triage = JobRequest {
            job: JobKind::Triage,
            previous_questions: &[],
            test_paths: &[],
            analysis: None,
            ..request
        };
        let text = request_json(&triage).expect("json");
        assert!(text.contains(r#""job":"triage""#));
        assert!(text.ends_with(r#""previous_questions":[],"test_paths":[],"analysis":null}"#));
        for (source, name) in [
            (TicketSource::GitLab, "gitlab"),
            (TicketSource::Jira, "jira"),
            (TicketSource::Sentry, "sentry"),
        ] {
            let other = Ticket {
                source,
                ..ticket.clone()
            };
            let text = request_json(&JobRequest {
                ticket: &other,
                ..triage
            })
            .expect("json");
            assert!(text.contains(&format!(r#""source":"{name}""#)), "{text}");
        }
    }

    #[test]
    fn analysis_must_be_utf8() {
        let ticket = ticket("t", "b");
        let base = sha();
        let request = JobRequest {
            job: JobKind::Fix,
            ticket: &ticket,
            base: &base,
            previous_questions: &[],
            test_paths: &[],
            analysis: Some(b"ok \xff no"),
        };
        assert_eq!(
            request_json(&request),
            Err(RequestProblem::AnalysisNotUtf8 { offset: 3 })
        );
    }

    #[test]
    fn hostile_ticket_text_is_escaped_json() {
        let ticket = ticket("--model opus \"$(id)\" `id`", "a\nb\0c\u{2028}\\");
        let base = sha();
        let request = JobRequest {
            job: JobKind::Reproduction,
            ticket: &ticket,
            base: &base,
            previous_questions: &[],
            test_paths: &[],
            analysis: None,
        };
        let text = request_json(&request).expect("json");
        assert!(!text.contains('\0') && !text.contains('\n'));
        let parsed = boneli_json::parse(
            text.as_bytes(),
            &boneli_json::Limits::new(1 << 16, 8, 64).expect("limits"),
        )
        .expect("parse");
        let back = parsed.get("ticket").expect("ticket");
        assert_eq!(
            back.get("title").and_then(Value::as_str),
            Some(ticket.title.as_str())
        );
        assert_eq!(
            back.get("body").and_then(Value::as_str),
            Some(ticket.body.as_str())
        );
    }

    use boneli_app::{AgentPolicy, CatalogueImage, Limits, PodLimits};
    use boneli_domain::{
        AttemptFeedback, AttemptRefusal, EvidenceRef, JudgeRule, TrialStep, Unsound,
    };

    const DIGEST: &str = "sha256:e13726ca0000000000000000000000000000000000000000000000000000ffff";

    fn evidence(n: u8) -> EvidenceRef {
        EvidenceRef::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).expect("ref")
    }

    fn policy() -> AgentPolicy {
        AgentPolicy {
            platform: "linux/amd64".to_owned(),
            egress: vec!["registry.npmjs.org:443".to_owned()],
            images: vec![CatalogueImage {
                image: "library/node".to_owned(),
                digest: DIGEST.to_owned(),
            }],
            max_pod: PodLimits {
                memory_bytes: 12_884_901_888,
                processes: 1_024,
                cpu_millis: 4_000,
                workspace_bytes: 6_442_450_944,
                workspace_inodes: 1_000_000,
                tmp_bytes: 5_368_709_120,
                shm_bytes: 67_108_864,
            },
            max_command: Limits {
                wall_ms: 2_400_000,
                output_bytes: 33_554_432,
            },
        }
    }

    fn step(attempt: u32, step: TrialStep, detail: &str) -> AttemptFeedback {
        AttemptFeedback {
            attempt,
            config: evidence(attempt as u8),
            refusal: AttemptRefusal::Step {
                step,
                detail: detail.to_owned(),
            },
            passed: Vec::new(),
            refused_hosts: Vec::new(),
            refused_hosts_left_out: 0,
        }
    }

    fn repo() -> RepoUrl {
        RepoUrl::new("file:///srv/app.git".to_owned())
    }

    fn first() -> EnvironmentRequest {
        EnvironmentRequest {
            commit: sha(),
            attempt: 1,
            policy: policy(),
            runners: vec!["node:test".to_owned(), "vitest".to_owned()],
            previous: Vec::new(),
            last_config: None,
        }
    }

    fn parsed(text: &str) -> Value {
        boneli_json::parse(
            text.as_bytes(),
            &boneli_json::Limits::new(1 << 23, 16, 1 << 16).expect("limits"),
        )
        .expect("parse")
    }

    /// Edge case: attempt 1 has `last_config: null`; byte-identical JSON
    /// for equal input.
    #[test]
    fn environment_request_first_attempt() {
        let text = environment_request_json(&repo(), &first()).expect("json");
        assert_eq!(
            text,
            format!(
                r#"{{"format":"boneli-environment-request 1","job":"propose_environment","repository":"file:///srv/app.git","commit":"{}","attempt":1,"policy":{{"platform":"linux/amd64","egress":["registry.npmjs.org:443"],"images":[{{"image":"library/node","digest":"{DIGEST}"}}],"max_pod":{{"memory_bytes":12884901888,"processes":1024,"cpu_millis":4000,"workspace_bytes":6442450944,"workspace_inodes":1000000,"tmp_bytes":5368709120,"shm_bytes":67108864}},"max_command":{{"wall_ms":2400000,"output_bytes":33554432}}}},"runners":["node:test","vitest"],"previous":[],"last_config":null}}"#,
                sha().as_str()
            )
        );
        assert_eq!(
            environment_request_json(&repo(), &first()).expect("again"),
            text
        );
    }

    /// Every member of an earlier attempt as the build hands it over, a
    /// step's refusal and a judge's; and nothing else: the attempt's
    /// evidence reference stays out.
    #[test]
    fn environment_request_carries_the_handed_feedback_only() {
        let mut baseline = step(1, TrialStep::Baseline, "the suite \"unit\" exited 1");
        baseline.refused_hosts = vec!["github.com:443".to_owned()];
        baseline.refused_hosts_left_out = 3;
        let judged = AttemptFeedback {
            attempt: 2,
            config: evidence(2),
            refusal: AttemptRefusal::Unsound(Unsound {
                rule: JudgeRule::SingleSurfaces,
                suite: Some("unit".to_owned()),
                detail: "the fail case passed".to_owned(),
            }),
            passed: vec![("unit".to_owned(), 12), ("e2e".to_owned(), 0)],
            refused_hosts: Vec::new(),
            refused_hosts_left_out: 0,
        };
        let request = EnvironmentRequest {
            attempt: 3,
            previous: vec![baseline, judged],
            last_config: Some(b"name = \"app\"\n".to_vec()),
            ..first()
        };
        let text = environment_request_json(&repo(), &request).expect("json");
        assert!(
            text.ends_with(
                r#""previous":[{"attempt":1,"step":"baseline","rule":null,"suite":null,"detail":"the suite \"unit\" exited 1","passed":[],"refused_hosts":["github.com:443"],"refused_hosts_left_out":3},{"attempt":2,"step":null,"rule":"single_surfaces","suite":"unit","detail":"the fail case passed","passed":[{"suite":"unit","passed":12},{"suite":"e2e","passed":0}],"refused_hosts":[],"refused_hosts_left_out":0}],"last_config":"name = \"app\"\n"}"#
            ),
            "{text}"
        );
        assert!(text.contains(r#""attempt":3,"#));
        for n in [1, 2] {
            assert!(!text.contains(evidence(n).as_str()), "{text}");
        }
        let value = parsed(&text);
        let keys = |v: &Value| -> Vec<String> {
            v.as_object()
                .expect("object")
                .keys()
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            keys(&value),
            [
                "format",
                "job",
                "repository",
                "commit",
                "attempt",
                "policy",
                "runners",
                "previous",
                "last_config"
            ]
        );
        for entry in value
            .get("previous")
            .and_then(Value::as_array)
            .expect("previous")
        {
            assert_eq!(
                keys(entry),
                [
                    "attempt",
                    "step",
                    "rule",
                    "suite",
                    "detail",
                    "passed",
                    "refused_hosts",
                    "refused_hosts_left_out"
                ]
            );
        }
    }

    /// Every step and every rule has its name.
    #[test]
    fn environment_request_names_every_step_and_rule() {
        let steps = [
            (TrialStep::Check, "check"),
            (TrialStep::Prepare, "prepare"),
            (TrialStep::Open, "open"),
            (TrialStep::Integrity, "integrity"),
            (TrialStep::Baseline, "baseline"),
            (TrialStep::Planted, "planted"),
        ];
        for (s, name) in steps {
            let request = EnvironmentRequest {
                attempt: 2,
                previous: vec![step(1, s, "d")],
                last_config: Some(b"x".to_vec()),
                ..first()
            };
            let text = environment_request_json(&repo(), &request).expect("json");
            assert!(
                text.contains(&format!(r#""step":"{name}","rule":null"#)),
                "{text}"
            );
        }
        let rules = [
            (JudgeRule::Repeat, "repeat"),
            (JudgeRule::Integrity, "integrity"),
            (JudgeRule::BaselineSurfaces, "baseline_surfaces"),
            (JudgeRule::BaselineSeesUnhandled, "baseline_sees_unhandled"),
            (JudgeRule::SingleSurfaces, "single_surfaces"),
            (JudgeRule::Routing, "routing"),
            (JudgeRule::Counted, "counted"),
            (JudgeRule::Guard(GuardRule::Control), "guard_control"),
            (JudgeRule::Guard(GuardRule::Todo), "guard_todo"),
            (JudgeRule::Guard(GuardRule::Worker), "guard_worker"),
            (JudgeRule::Guard(GuardRule::Crawler), "guard_crawler"),
            (JudgeRule::Guard(GuardRule::Crash), "guard_crash"),
            (JudgeRule::Guard(GuardRule::Idle), "guard_idle"),
            (JudgeRule::Guard(GuardRule::Late), "guard_late"),
            (JudgeRule::Guard(GuardRule::Restart), "guard_restart"),
            (JudgeRule::Guard(GuardRule::Link), "guard_link"),
        ];
        for (rule, name) in rules {
            let mut feedback = step(1, TrialStep::Check, "d");
            feedback.refusal = AttemptRefusal::Unsound(Unsound {
                rule,
                suite: None,
                detail: "d".to_owned(),
            });
            let request = EnvironmentRequest {
                attempt: 2,
                previous: vec![feedback],
                last_config: Some(b"x".to_vec()),
                ..first()
            };
            let text = environment_request_json(&repo(), &request).expect("json");
            assert!(
                text.contains(&format!(r#""step":null,"rule":"{name}","suite":null"#)),
                "{text}"
            );
        }
    }

    /// The detail of the request's one earlier attempt, a `Baseline`
    /// refusal with `detail`.
    fn detail_of(detail: String) -> String {
        let request = EnvironmentRequest {
            attempt: 2,
            previous: vec![step(1, TrialStep::Baseline, &detail)],
            last_config: Some(b"x".to_vec()),
            ..first()
        };
        let text = environment_request_json(&repo(), &request).expect("json");
        parsed(&text)
            .get("previous")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(|e| e.get("detail"))
            .and_then(Value::as_str)
            .expect("detail")
            .to_owned()
    }

    /// Edge case: a feedback detail of 8,192 bytes is kept and one of
    /// 8,193 is cut in the middle, with the marker of
    /// `boneli_app::build_bounds::cap_middle`, to at most 8,192; both ends
    /// stay.
    #[test]
    fn environment_request_cuts_each_detail() {
        let at = "d".repeat(MAX_FEEDBACK_DETAIL_BYTES);
        assert_eq!(detail_of(at.clone()), at);
        let over = detail_of(format!("a{}e", "d".repeat(MAX_FEEDBACK_DETAIL_BYTES - 1)));
        assert!(over.len() <= MAX_FEEDBACK_DETAIL_BYTES, "{}", over.len());
        assert!(over.contains(" [cut in the middle, 8193 bytes in all] "));
        assert!(over.starts_with("addd") && over.ends_with("ddde"));
        // A cut never splits a character.
        let wide = detail_of("€".repeat(MAX_FEEDBACK_DETAIL_BYTES));
        assert!(wide.len() <= MAX_FEEDBACK_DETAIL_BYTES);
        assert!(wide.starts_with('€') && wide.ends_with('€'));
    }

    /// Review run 1 of PR #275: a failing prepare step as
    /// `boneli-replica-toml` writes it (`prepare.step[k]: <status>;
    /// stderr: <the last 4,096 bytes, escape_ascii>; refused calls ...`),
    /// whose stderr is a progress bar and then the error. Escaped, each
    /// `█` is 12 bytes, so the detail is 13,065 bytes; the request keeps
    /// the step's words, the error line and the refused calls.
    #[test]
    fn environment_request_keeps_both_ends_of_a_step_detail() {
        let mut stderr: Vec<u8> = Vec::new();
        for _ in 0..60 {
            stderr.extend_from_slice("Downloading Chromium ".as_bytes());
            stderr.extend_from_slice("█".repeat(20).as_bytes());
            stderr.push(b'\r');
        }
        stderr.extend_from_slice(
            b"\nError: EACCES: permission denied, mkdir '/home/node/.cache/ms-playwright'\n",
        );
        let start = stderr.len() - 4_096;
        let detail = format!(
            "prepare.step[2]: Code(1); stderr: ...{}; refused calls (complete): mount mount_setattr x12;",
            stderr[start..].escape_ascii()
        );
        assert_eq!(detail.len(), 13_065);
        let request = EnvironmentRequest {
            attempt: 2,
            previous: vec![step(1, TrialStep::Prepare, &detail)],
            last_config: Some(b"x".to_vec()),
            ..first()
        };
        let text = environment_request_json(&repo(), &request).expect("json");
        let kept = parsed(&text)
            .get("previous")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(|e| e.get("detail"))
            .and_then(Value::as_str)
            .expect("detail")
            .to_owned();
        assert!(kept.len() <= MAX_FEEDBACK_DETAIL_BYTES, "{}", kept.len());
        assert!(
            kept.starts_with("prepare.step[2]: Code(1); stderr: ..."),
            "{kept}"
        );
        assert!(kept.contains("Error: EACCES: permission denied"), "{kept}");
        assert!(
            kept.ends_with("; refused calls (complete): mount mount_setattr x12;"),
            "{kept}"
        );
        assert!(kept.contains(" [cut in the middle, 13065 bytes in all] "));
    }

    #[test]
    fn environment_request_last_config_must_be_utf8() {
        let request = EnvironmentRequest {
            attempt: 2,
            previous: vec![step(1, TrialStep::Check, "d")],
            last_config: Some(b"name = \xff".to_vec()),
            ..first()
        };
        assert_eq!(
            environment_request_json(&repo(), &request),
            Err(RequestProblem::LastConfigNotUtf8 { offset: 7 })
        );
    }

    /// Feedback holds command output, which can hold anything: it is
    /// escaped JSON and parses back to the same text.
    #[test]
    fn environment_request_escapes_hostile_feedback() {
        let hostile = "a\nb\0c\u{2028}\\\"\u{1b}[31m $(id)";
        let request = EnvironmentRequest {
            attempt: 2,
            previous: vec![step(1, TrialStep::Prepare, hostile)],
            last_config: Some(hostile.as_bytes().to_vec()),
            ..first()
        };
        let text = environment_request_json(&repo(), &request).expect("json");
        assert!(!text.contains('\0') && !text.contains('\n'));
        let value = parsed(&text);
        assert_eq!(
            value.get("last_config").and_then(Value::as_str),
            Some(hostile)
        );
        assert_eq!(
            value
                .get("previous")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(|e| e.get("detail"))
                .and_then(Value::as_str),
            Some(hostile)
        );
    }

    /// The largest request the build can hand over (ADR-072, D11): 31
    /// earlier attempts (the 32nd attempt's request), each with a detail
    /// past the cut, 64 refused hosts of 259 bytes and 16 suites of
    /// 63-byte names, and a last configuration of 262,144 bytes; every
    /// text a control character, which JSON escapes to 6 bytes. Its size,
    /// 6,405,387 bytes, is what D11 asks the pod's `/tmp` to hold for the
    /// request; a change of a bound changes it here first.
    #[test]
    fn environment_request_at_the_bounds() {
        let worst = |n: usize| "\u{1}".repeat(n);
        let entry = |attempt: u32| AttemptFeedback {
            attempt,
            config: evidence(1),
            refusal: AttemptRefusal::Unsound(Unsound {
                rule: JudgeRule::BaselineSeesUnhandled,
                suite: Some(worst(63)),
                detail: worst(2 * MAX_FEEDBACK_DETAIL_BYTES),
            }),
            passed: (0..16).map(|_| (worst(63), u64::MAX)).collect(),
            refused_hosts: (0..64).map(|_| worst(259)).collect(),
            refused_hosts_left_out: u64::MAX,
        };
        let request = EnvironmentRequest {
            attempt: 32,
            previous: (1..32).map(entry).collect(),
            last_config: Some(worst(262_144).into_bytes()),
            ..first()
        };
        let text = environment_request_json(&repo(), &request).expect("json");
        println!("the largest environment request: {} bytes", text.len());
        assert_eq!(text.len(), 6_405_387);
        assert_eq!(
            parsed(&text)
                .get("previous")
                .and_then(Value::as_array)
                .map(<[Value]>::len),
            Some(31)
        );
    }
}
