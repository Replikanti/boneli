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

use std::fmt;

use boneli_domain::{CommitSha, Ticket, TicketSource};
use boneli_json::{Object, Value};

use crate::invocation::JobKind;

/// The request file's format tag.
pub const REQUEST_FORMAT: &str = "boneli-agent-request 1";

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
}

impl fmt::Display for RequestProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestProblem::AnalysisNotUtf8 { offset } => {
                write!(f, "the analysis is not UTF-8 at byte {offset}")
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
    let ticket = request.ticket;
    let mut ticket_object = Object::with_capacity(4);
    ticket_object.insert("source", source_name(ticket.source));
    ticket_object.insert("key", ticket.key.as_str());
    ticket_object.insert("title", ticket.title.as_str());
    ticket_object.insert("body", ticket.body.as_str());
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
}
