//! The structured output of the jobs that answer with one: triage and root
//! cause (ADR-053, D1).
//!
//! Claude Code validates `structured_output` against the schema passed
//! with `--json-schema`, but that check runs in the pod, so it is not
//! trusted: [`triage_verdict`] and [`root_cause`] check every rule again,
//! and the domain's blank rule on top.

use std::fmt;

use boneli_domain::values::is_blank;
use boneli_domain::{Citation, CommitSha, TriageVerdict};
use boneli_json::{Object, Value};

/// The schema of the triage job's `structured_output`: a verdict, and the
/// questions for the reporter, none when it is `ready`.
pub const TRIAGE_SCHEMA: &str = r#"{"type":"object","properties":{"verdict":{"type":"string","enum":["ready","needs_information"]},"questions":{"type":"array","items":{"type":"string","minLength":1}}},"required":["verdict","questions"],"additionalProperties":false}"#;

/// The schema of the root-cause job's `structured_output`: the analysis and
/// its citations into the base commit, each a repository-relative path, a
/// 1-based line and the quoted text. The commit is the request's base and
/// is set by the adapter, not by the model.
pub const ROOT_CAUSE_SCHEMA: &str = r#"{"type":"object","properties":{"analysis":{"type":"string","minLength":1},"citations":{"type":"array","items":{"type":"object","properties":{"path":{"type":"string","minLength":1},"line":{"type":"integer","minimum":1,"maximum":4294967295},"quote":{"type":"string","minLength":1}},"required":["path","line","quote"],"additionalProperties":false}}},"required":["analysis","citations"],"additionalProperties":false}"#;

/// Why a structured output was refused. Names the member, never its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputProblem {
    /// The result has no `structured_output`.
    Missing,
    /// Not an object, a member missing or of the wrong type, or a member
    /// the schema does not have.
    Shape {
        /// Where: `structured_output` or a member path such as
        /// `citations[2].line`.
        at: String,
    },
    /// A verdict other than `ready` and `needs_information`, or `ready`
    /// with questions, or `needs_information` without.
    Verdict,
    /// A text that renders as nothing (`is_blank`).
    Blank {
        /// The member path.
        at: String,
    },
    /// A line outside 1..=4,294,967,295, or not an integer lexeme.
    Line {
        /// The member path.
        at: String,
    },
}

impl fmt::Display for OutputProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputProblem::Missing => f.write_str("the result has no structured_output"),
            OutputProblem::Shape { at } => {
                write!(f, "structured_output does not match its schema at {at}")
            }
            OutputProblem::Verdict => f.write_str(
                "structured_output's verdict is not ready without questions or needs_information with questions",
            ),
            OutputProblem::Blank { at } => write!(f, "structured_output's {at} is blank"),
            OutputProblem::Line { at } => {
                write!(f, "structured_output's {at} is not a line number of 1 to 4294967295")
            }
        }
    }
}

/// The triage verdict of `output`: `ready` with no questions, or
/// `needs_information` with at least one question, none blank. Any other
/// member is refused.
pub fn triage_verdict(output: Option<&Value>) -> Result<TriageVerdict, OutputProblem> {
    let object = exact_object(
        output.ok_or(OutputProblem::Missing)?,
        "structured_output",
        &["verdict", "questions"],
    )?;
    let verdict = string(object, "verdict", "verdict")?;
    let items = array(object, "questions", "questions")?;
    let mut questions = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("questions[{i}]");
        let question = item.as_str().ok_or_else(|| shape(&at))?;
        if is_blank(question) {
            return Err(OutputProblem::Blank { at });
        }
        questions.push(question.to_owned());
    }
    match (verdict, questions.is_empty()) {
        ("ready", true) => Ok(TriageVerdict::Ready),
        ("needs_information", false) => Ok(TriageVerdict::NeedsInformation { questions }),
        _ => Err(OutputProblem::Verdict),
    }
}

/// The analysis and citations of `output`. Every citation's commit is
/// `base`, whatever the model wrote; the analysis and every quote and path
/// must not be blank, and a line is an integer lexeme of 1 to
/// 4,294,967,295 (`1.0` and `1e0` are refused). The domain checks the
/// citations against the commit afterwards (ADR-002).
pub fn root_cause(
    output: Option<&Value>,
    base: &CommitSha,
) -> Result<(Vec<u8>, Vec<Citation>), OutputProblem> {
    let object = exact_object(
        output.ok_or(OutputProblem::Missing)?,
        "structured_output",
        &["analysis", "citations"],
    )?;
    let analysis = string(object, "analysis", "analysis")?;
    if is_blank(analysis) {
        return Err(OutputProblem::Blank {
            at: "analysis".to_owned(),
        });
    }
    let items = array(object, "citations", "citations")?;
    let mut citations = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("citations[{i}]");
        let citation = exact_object(item, &at, &["path", "line", "quote"])?;
        let path = string(citation, "path", &format!("{at}.path"))?;
        if is_blank(path) {
            return Err(OutputProblem::Blank {
                at: format!("{at}.path"),
            });
        }
        let line_at = format!("{at}.line");
        let line = citation
            .get("line")
            .and_then(Value::as_number)
            .ok_or_else(|| shape(&line_at))?
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or(OutputProblem::Line { at: line_at })?;
        let quote = string(citation, "quote", &format!("{at}.quote"))?;
        if is_blank(quote) {
            return Err(OutputProblem::Blank {
                at: format!("{at}.quote"),
            });
        }
        citations.push(Citation {
            path: path.to_owned(),
            line,
            sha: base.clone(),
            quote: quote.to_owned(),
        });
    }
    Ok((analysis.as_bytes().to_vec(), citations))
}

fn shape(at: &str) -> OutputProblem {
    OutputProblem::Shape { at: at.to_owned() }
}

/// `value` as an object with exactly the members `keys`.
fn exact_object<'v>(
    value: &'v Value,
    at: &str,
    keys: &[&str],
) -> Result<&'v Object, OutputProblem> {
    let object = value.as_object().ok_or_else(|| shape(at))?;
    for key in object.keys() {
        if !keys.contains(&key) {
            return Err(shape(&format!("{at}.{key}")));
        }
    }
    for key in keys {
        if !object.contains_key(key) {
            return Err(shape(&format!("{at}.{key}")));
        }
    }
    Ok(object)
}

fn string<'v>(object: &'v Object, key: &str, at: &str) -> Result<&'v str, OutputProblem> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(at))
}

fn array<'v>(object: &'v Object, key: &str, at: &str) -> Result<&'v [Value], OutputProblem> {
    object
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| shape(at))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Value {
        boneli_json::parse(
            text.as_bytes(),
            &boneli_json::Limits::new(1 << 16, 32, 1 << 12).expect("limits"),
        )
        .expect("JSON")
    }

    fn base() -> CommitSha {
        CommitSha::parse(&"a".repeat(40)).expect("sha")
    }

    #[test]
    fn schemas_are_json_with_no_extra_members() {
        for schema in [TRIAGE_SCHEMA, ROOT_CAUSE_SCHEMA] {
            let value = json(schema);
            assert_eq!(boneli_json::to_string(&value).expect("serialize"), schema);
            assert_eq!(
                value.get("additionalProperties").and_then(Value::as_bool),
                Some(false)
            );
        }
        let item = json(ROOT_CAUSE_SCHEMA);
        let citation = item
            .get("properties")
            .and_then(|p| p.get("citations"))
            .and_then(|c| c.get("items"))
            .expect("items");
        assert_eq!(
            citation
                .get("additionalProperties")
                .and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn triage_output_rules() {
        assert_eq!(
            triage_verdict(Some(&json(r#"{"verdict":"ready","questions":[]}"#))),
            Ok(TriageVerdict::Ready)
        );
        assert_eq!(
            triage_verdict(Some(&json(
                r#"{"verdict":"needs_information","questions":["Which version?"]}"#
            ))),
            Ok(TriageVerdict::NeedsInformation {
                questions: vec!["Which version?".to_owned()]
            })
        );
        assert_eq!(
            triage_verdict(Some(&json(r#"{"verdict":"ready","questions":["Why?"]}"#))),
            Err(OutputProblem::Verdict)
        );
        assert_eq!(
            triage_verdict(Some(&json(
                r#"{"verdict":"needs_information","questions":[]}"#
            ))),
            Err(OutputProblem::Verdict)
        );
        assert_eq!(
            triage_verdict(Some(&json(r#"{"verdict":"maybe","questions":[]}"#))),
            Err(OutputProblem::Verdict)
        );
        assert_eq!(
            triage_verdict(Some(&json(
                "{\"verdict\":\"needs_information\",\"questions\":[\"\u{200B}\"]}"
            ))),
            Err(OutputProblem::Blank {
                at: "questions[0]".to_owned()
            })
        );
        assert_eq!(
            triage_verdict(Some(&json(r#"{"verdict":"ready","questions":[],"x":1}"#))),
            Err(OutputProblem::Shape {
                at: "structured_output.x".to_owned()
            })
        );
        assert_eq!(
            triage_verdict(Some(&json(r#"{"verdict":"ready"}"#))),
            Err(OutputProblem::Shape {
                at: "structured_output.questions".to_owned()
            })
        );
        assert_eq!(
            triage_verdict(Some(&json(
                r#"{"verdict":"needs_information","questions":[1]}"#
            ))),
            Err(OutputProblem::Shape {
                at: "questions[0]".to_owned()
            })
        );
        assert_eq!(triage_verdict(None), Err(OutputProblem::Missing));
        assert!(triage_verdict(Some(&json("[]"))).is_err());
        assert!(triage_verdict(Some(&json("null"))).is_err());
    }

    fn citation(line: &str, path: &str, quote: &str) -> Value {
        json(&format!(
            r#"{{"analysis":"The parser drops the last byte.","citations":[{{"path":{path},"line":{line},"quote":{quote}}}]}}"#
        ))
    }

    #[test]
    fn citation_output_rules() {
        let ok = |line: &str| root_cause(Some(&citation(line, "\"src/a.rs\"", "\"x\"")), &base());
        for line in ["0", "4294967296", "1.0", "-1", "1e0", "\"1\"", "-0"] {
            assert!(ok(line).is_err(), "{line}");
        }
        assert_eq!(
            ok("0"),
            Err(OutputProblem::Line {
                at: "citations[0].line".to_owned()
            })
        );
        for line in ["1", "4294967295"] {
            let (analysis, citations) = ok(line).expect(line);
            assert_eq!(analysis, b"The parser drops the last byte.");
            assert_eq!(citations.len(), 1);
            assert_eq!(citations[0].line.to_string(), line);
            assert_eq!(citations[0].sha, base());
            assert_eq!(citations[0].path, "src/a.rs");
        }
        assert_eq!(
            root_cause(Some(&citation("1", "\"src/a.rs\"", "\"  \"")), &base()),
            Err(OutputProblem::Blank {
                at: "citations[0].quote".to_owned()
            })
        );
        assert_eq!(
            root_cause(Some(&citation("1", "\"\"", "\"x\"")), &base()),
            Err(OutputProblem::Blank {
                at: "citations[0].path".to_owned()
            })
        );
        // A `sha` the model writes is a member the schema lacks.
        let with_sha = json(
            r#"{"analysis":"a","citations":[{"path":"a","line":1,"quote":"q","sha":"bbbb"}]}"#,
        );
        assert_eq!(
            root_cause(Some(&with_sha), &base()),
            Err(OutputProblem::Shape {
                at: "citations[0].sha".to_owned()
            })
        );
        assert_eq!(
            root_cause(
                Some(&json("{\"analysis\":\"\u{200B}\",\"citations\":[]}")),
                &base()
            ),
            Err(OutputProblem::Blank {
                at: "analysis".to_owned()
            })
        );
        assert_eq!(root_cause(None, &base()), Err(OutputProblem::Missing));
        let (_, none) = root_cause(Some(&json(r#"{"analysis":"a","citations":[]}"#)), &base())
            .expect("no citations");
        assert!(none.is_empty());
    }
}
