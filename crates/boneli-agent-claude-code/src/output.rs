//! The structured output of the jobs that answer with one: triage, root
//! cause (ADR-053, D1), the environment job (ADR-072, D11) and the probe
//! job (ADR-115, D1).
//!
//! Claude Code validates `structured_output` against the schema passed
//! with `--json-schema`, but that check runs in the pod, so it is not
//! trusted: [`triage_verdict`], [`root_cause`],
//! [`environment_proposal`] and [`guessed_paths`] check every rule again,
//! and the domain's blank rule on top. The one thing [`root_cause`] passes
//! on is what the citation gate judges: an empty list, and a citation of
//! the reproduction test, which [`root_cause_schema`] excludes in the pod
//! so that the agent can correct it (ADR-128).

use std::fmt;

use boneli_app::EnvironmentProposal;
use boneli_domain::values::is_blank;
use boneli_domain::{Citation, CommitSha, MAX_GUESSED_PATH_BYTES, SuitePlan, TriageVerdict};
use boneli_json::{Object, Value};

/// The schema of the triage job's `structured_output`: a verdict, and the
/// questions for the reporter, none when it is `ready`.
pub const TRIAGE_SCHEMA: &str = r#"{"type":"object","properties":{"verdict":{"type":"string","enum":["ready","needs_information"]},"questions":{"type":"array","items":{"type":"string","minLength":1}}},"required":["verdict","questions"],"additionalProperties":false}"#;

/// The schema of the root-cause job's `structured_output`: the analysis and
/// its citations into the base commit, each a repository-relative path, a
/// 1-based line and the quoted text. The commit is the request's base and
/// is set by the adapter, not by the model.
///
/// The descriptions tell the agent the rule of the citation gate, so it
/// does not depend on the playbook: a citation names a file as it is at
/// the base commit, never the reproduction test, which is only in the
/// job's workspace. A job gets the schema of [`root_cause_schema`], which
/// also excludes the test's path (ADR-128).
pub const ROOT_CAUSE_SCHEMA: &str = r#"{"type":"object","properties":{"analysis":{"type":"string","minLength":1},"citations":{"type":"array","description":"The evidence for the analysis, at least one citation. Each citation is checked against the repository at the base commit, so it must name a file that exists there and quote it as it is there. The reproduction test (test_paths in the request file) is not at the base commit: do not cite it.","minItems":1,"items":{"type":"object","properties":{"path":{"type":"string","minLength":1,"description":"The file, relative to the repository root, as it is named at the base commit. Never the reproduction test."},"line":{"type":"integer","minimum":1,"maximum":4294967295,"description":"The line of the file at the base commit where the quote starts, from 1."},"quote":{"type":"string","minLength":1,"description":"The text of that line, or of the lines from it on, copied from the file at the base commit."}},"required":["path","line","quote"],"additionalProperties":false}}},"required":["analysis","citations"],"additionalProperties":false}"#;

/// The `path` member of [`ROOT_CAUSE_SCHEMA`] up to its closing brace.
const PATH_MEMBER: &str = r#""path":{"type":"string","minLength":1,"description":"The file, relative to the repository root, as it is named at the base commit. Never the reproduction test.""#;

/// The schema of one root cause job: [`ROOT_CAUSE_SCHEMA`], and with
/// `test_path`, the file the run's own reproduction test adds, a `not` on
/// a citation's path that excludes exactly that string. Claude Code
/// checks an answer against it in the pod and hands a citation of the
/// test back to the agent, which corrects it in the same session; the
/// citation gate judges whatever arrives (ADR-128).
pub fn root_cause_schema(test_path: Option<&str>) -> String {
    let Some(path) = test_path else {
        return ROOT_CAUSE_SCHEMA.to_owned();
    };
    let Ok(path) = boneli_json::to_string(&Value::String(path.to_owned())) else {
        return ROOT_CAUSE_SCHEMA.to_owned();
    };
    ROOT_CAUSE_SCHEMA.replacen(
        PATH_MEMBER,
        &format!(r#"{PATH_MEMBER},"not":{{"const":{path}}}"#),
        1,
    )
}

/// The schema of the environment job's `structured_output` (ADR-072,
/// D11): a proposal, a configuration with one plan per suite, or a
/// question for the operator. Every member is required, and each kind is
/// a closed variant through `if`/`then`/`else` on `kind`, not `oneOf`:
/// the schema becomes the input schema of claude's `StructuredOutput`
/// tool, and a combinator at its root is a form the Messages API has
/// refused in tool schemas, which would fail every job (D11). A proposal
/// has a configuration that is not
/// blank, at least one plan and an empty question; a question has an
/// empty configuration, no plans and a text that is not blank. A plan
/// names a suite of the configuration and one of the runners the request
/// offers; where the planted files go is the runner's choice (ADR-072,
/// D13). The bounds are the adapter's, in characters where the schema
/// counts characters (the question's chosen so that it implies the byte
/// bound); claude checks an output against the schema in the pod and
/// hands a mismatch back to the model, and [`environment_proposal`]
/// checks every rule again, in bytes.
pub const ENVIRONMENT_SCHEMA: &str = r#"{"type":"object","properties":{"kind":{"type":"string","enum":["proposal","question"]},"config":{"type":"string","maxLength":262144},"suites":{"type":"array","maxItems":16,"items":{"type":"object","properties":{"name":{"type":"string","pattern":"^[a-z0-9-]{1,63}$"},"runner":{"type":"string","minLength":1,"maxLength":63}},"required":["name","runner"],"additionalProperties":false}},"question":{"type":"string","maxLength":1024}},"required":["kind","config","suites","question"],"additionalProperties":false,"if":{"properties":{"kind":{"const":"proposal"}}},"then":{"properties":{"config":{"minLength":1,"pattern":"[^\\p{White_Space}\\p{Default_Ignorable_Code_Point}]"},"suites":{"minItems":1},"question":{"maxLength":0}}},"else":{"properties":{"config":{"maxLength":0},"suites":{"maxItems":0},"question":{"minLength":1,"pattern":"[^\\p{White_Space}\\p{Default_Ignorable_Code_Point}]"}}}}"#;

/// The pattern [`ENVIRONMENT_SCHEMA`] gives a text that must not be blank:
/// one character that is neither `White_Space` nor a
/// `Default_Ignorable_Code_Point`, the domain's `is_blank` in a regular
/// expression with the `u` flag, as Ajv 8 in the pinned claude compiles a
/// `pattern` (review run 2 of PR #275; ADR-072, D11).
pub const NOT_BLANK_PATTERN: &str = r"[^\p{White_Space}\p{Default_Ignorable_Code_Point}]";

/// The schema of the probe job's `structured_output` (ADR-115, D1): the
/// paths the ticket's fix changes, 1 to [`MAX_GUESSED_PATHS`] of them,
/// each a string of 1 to [`MAX_GUESSED_PATH_CHARS`] characters. Nothing
/// else: the playbook asks for bare paths relative to the repository's
/// root, one per entry. The bounds are the domain's (`judge_guess`), the
/// length in characters so that it implies the byte bound; claude hands a
/// mismatch back to the model, and [`guessed_paths`] checks the rules
/// again.
///
/// [`MAX_GUESSED_PATHS`]: boneli_domain::MAX_GUESSED_PATHS
pub const GUESS_SCHEMA: &str = r#"{"type":"object","properties":{"paths":{"type":"array","minItems":1,"maxItems":5,"items":{"type":"string","minLength":1,"maxLength":1023}}},"required":["paths"],"additionalProperties":false}"#;

/// The longest guessed path [`GUESS_SCHEMA`] admits, in characters: a
/// character is at most 4 bytes in UTF-8, so a path within it is always
/// within the domain's [`MAX_GUESSED_PATH_BYTES`] (4,095), as
/// [`MAX_QUESTION_CHARS`] is for a question.
pub const MAX_GUESSED_PATH_CHARS: usize = MAX_GUESSED_PATH_BYTES / 4;

/// The longest configuration a proposal may carry, in bytes: the replica
/// format's whole file (ADR-058, D8), which is also the most `adopt`
/// writes (`boneli_app::MAX_ADOPTED_CONFIG_BYTES`), so a longer one could
/// never load.
pub const MAX_PROPOSAL_CONFIG_BYTES: usize = 262_144;

/// The longest question, in bytes (ADR-072, D11): the cut ADR-058 D9 gives
/// a command's output in a detail, one screen for the operator who answers
/// it. The build keeps up to `boneli_app::MAX_DETAIL_BYTES` (1 MiB) of a
/// question; the adapter is stricter, so a question is read whole, never
/// cut.
pub const MAX_QUESTION_BYTES: usize = 4_096;

/// The longest question [`ENVIRONMENT_SCHEMA`] admits, in characters: a
/// character is at most 4 bytes in UTF-8, so a question within it is
/// always within [`MAX_QUESTION_BYTES`], and claude's own check in the pod
/// makes the model shorten a longer one before the job ends (D11).
pub const MAX_QUESTION_CHARS: usize = MAX_QUESTION_BYTES / 4;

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
    /// A `kind` other than `proposal` and `question`.
    Kind,
    /// A member the `kind` leaves empty is not: a proposal's question, a
    /// question's configuration or plans.
    NotEmpty {
        /// The member path.
        at: String,
    },
    /// A text over its bound, in bytes.
    TooLong {
        /// The member path.
        at: String,
        /// Its length in bytes.
        length: usize,
        /// The bound.
        max: usize,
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
            OutputProblem::Kind => {
                f.write_str("structured_output's kind is neither proposal nor question")
            }
            OutputProblem::NotEmpty { at } => write!(
                f,
                "structured_output's {at} is not empty, which its kind requires"
            ),
            OutputProblem::TooLong { at, length, max } => write!(
                f,
                "structured_output's {at} is {length} bytes, over {max}"
            ),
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
///
/// An empty list and a citation of the reproduction test, which the
/// schema refuses in the pod ([`root_cause_schema`]), are the one thing
/// this passes on: the citation gate judges them and fails (ADR-128).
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

/// The environment job's proposal in `output` (ADR-072, D11): exactly the
/// four members; `kind` `proposal` or `question`; a proposal's
/// configuration not blank and at most [`MAX_PROPOSAL_CONFIG_BYTES`], its
/// plans each an object of exactly `name` and `runner`, and its question
/// empty; a question not blank and at most [`MAX_QUESTION_BYTES`], with an
/// empty configuration and no plans. The plans' count, names and runners
/// are the build's to judge: its `Check` refuses a plan it cannot plant
/// and the agent gets another attempt, where a refusal here would end the
/// build (D9). [`ENVIRONMENT_SCHEMA`] asks for them all the same, so
/// claude's own check corrects the model first.
pub fn environment_proposal(output: Option<&Value>) -> Result<EnvironmentProposal, OutputProblem> {
    let object = exact_object(
        output.ok_or(OutputProblem::Missing)?,
        "structured_output",
        &["kind", "config", "suites", "question"],
    )?;
    let kind = string(object, "kind", "kind")?;
    let config = string(object, "config", "config")?;
    let items = array(object, "suites", "suites")?;
    let question = string(object, "question", "question")?;
    let bounded = |at: &str, text: &str, max: usize| {
        if text.len() > max {
            return Err(OutputProblem::TooLong {
                at: at.to_owned(),
                length: text.len(),
                max,
            });
        }
        if is_blank(text) {
            return Err(OutputProblem::Blank { at: at.to_owned() });
        }
        Ok(())
    };
    let not_empty = |at: &str| OutputProblem::NotEmpty { at: at.to_owned() };
    match kind {
        "proposal" => {
            if !question.is_empty() {
                return Err(not_empty("question"));
            }
            bounded("config", config, MAX_PROPOSAL_CONFIG_BYTES)?;
            // The plans as written: the build's `Check` refuses one it
            // cannot plant with feedback for another attempt (D11).
            let mut suites = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let at = format!("suites[{i}]");
                let plan = exact_object(item, &at, &["name", "runner"])?;
                let name = string(plan, "name", &format!("{at}.name"))?;
                let runner = string(plan, "runner", &format!("{at}.runner"))?;
                suites.push(SuitePlan {
                    suite: name.to_owned(),
                    runner: runner.to_owned(),
                });
            }
            Ok(EnvironmentProposal::Config {
                bytes: config.as_bytes().to_vec(),
                suites,
            })
        }
        "question" => {
            if !config.is_empty() {
                return Err(not_empty("config"));
            }
            if !items.is_empty() {
                return Err(not_empty("suites"));
            }
            bounded("question", question, MAX_QUESTION_BYTES)?;
            Ok(EnvironmentProposal::Question {
                text: question.to_owned(),
            })
        }
        _ => Err(OutputProblem::Kind),
    }
}

/// The paths of the probe job's `output` (ADR-115, D1 and D2): exactly
/// the member `paths`, an array of strings, as the model gave them, each
/// at most [`MAX_GUESSED_PATH_BYTES`] bytes: the one rule the domain's
/// `judge_guess` applies only after it looks for a hit, checked here so
/// that no entry it reads is longer than a path. The counts, the cap on
/// a list in one entry, the path rule and the written forms are the
/// domain's, judged against the truth this adapter never sees, so a
/// guess that names a truth path is a hit whatever its runs (review run
/// 1 of #360 part 2): an empty list and a long list reach it as given.
pub fn guessed_paths(output: Option<&Value>) -> Result<Vec<String>, OutputProblem> {
    let object = exact_object(
        output.ok_or(OutputProblem::Missing)?,
        "structured_output",
        &["paths"],
    )?;
    let items = array(object, "paths", "paths")?;
    let mut paths = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("paths[{i}]");
        let path = item.as_str().ok_or_else(|| shape(&at))?;
        if path.len() > MAX_GUESSED_PATH_BYTES {
            return Err(OutputProblem::TooLong {
                at,
                length: path.len(),
                max: MAX_GUESSED_PATH_BYTES,
            });
        }
        paths.push(path.to_owned());
    }
    Ok(paths)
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
    use boneli_app::{MAX_BUILD_NAME_BYTES, MAX_BUILD_SUITES};
    use boneli_domain::MAX_GUESSED_PATHS;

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

    /// The `path` member's own schema in a root cause schema.
    fn path_schema(schema: &Value) -> &Object {
        schema
            .get("properties")
            .and_then(|p| p.get("citations"))
            .and_then(|c| c.get("items"))
            .and_then(|i| i.get("properties"))
            .and_then(|p| p.get("path"))
            .and_then(Value::as_object)
            .expect("the path's schema")
    }

    /// The path a root cause schema excludes.
    fn excluded(schema: &str) -> String {
        path_schema(&json(schema))
            .get("not")
            .and_then(|n| n.get("const"))
            .and_then(Value::as_str)
            .expect("not.const")
            .to_owned()
    }

    #[test]
    fn root_cause_schema_differs_by_the_excluded_path_only() {
        assert_eq!(root_cause_schema(None), ROOT_CAUSE_SCHEMA);
        let with = root_cause_schema(Some("tests/repro.test"));
        let exclusion = r#","not":{"const":"tests/repro.test"}"#;
        assert_eq!(with.matches(exclusion).count(), 1, "{with}");
        assert_eq!(with.replacen(exclusion, "", 1), ROOT_CAUSE_SCHEMA);
        // It is the last member of `path`, and of nothing else.
        let value = json(&with);
        let members: Vec<&str> = path_schema(&value).keys().collect();
        assert_eq!(members, ["type", "minLength", "description", "not"]);
        assert_eq!(excluded(&with), "tests/repro.test");
        assert_eq!(boneli_json::to_string(&value).expect("serialize"), with);
    }

    /// What the request says (ADR-128): every part of a citation is about
    /// the base commit, the test is named as what not to cite, and an
    /// empty list is the agent's to correct.
    #[test]
    fn root_cause_schema_says_what_a_citation_is() {
        let value = json(ROOT_CAUSE_SCHEMA);
        let citations = value
            .get("properties")
            .and_then(|p| p.get("citations"))
            .expect("citations");
        assert_eq!(
            citations
                .get("minItems")
                .and_then(Value::as_number)
                .and_then(boneli_json::Number::as_u64),
            Some(1)
        );
        let text = |of: Option<&Value>| -> String {
            of.and_then(|v| v.get("description"))
                .and_then(Value::as_str)
                .expect("a description")
                .to_owned()
        };
        let list = text(Some(citations));
        assert!(list.contains("base commit") && list.contains("test_paths"));
        assert!(list.contains("do not cite it"), "{list}");
        let members = citations.get("items").and_then(|i| i.get("properties"));
        for member in ["path", "line", "quote"] {
            let description = text(members.and_then(|m| m.get(member)));
            assert!(description.contains("base commit"), "{member}");
        }
        let path = text(members.and_then(|m| m.get("path")));
        assert!(path.contains("Never the reproduction test"), "{path}");
    }

    #[test]
    fn root_cause_schema_round_trips_hostile_paths() {
        for path in [
            "a\"b/'c'.js",
            "a\\b.js",
            "\"}}}}}}",
            "line\nbreak.js",
            "tab\tnul-free\u{1}\u{1f}.js",
            "\u{202E}sj.tset",
            "zero\u{200B}width.js",
            "$(x)/`y`.js",
            "-rf",
            "test/\u{10FFFF}.js",
        ] {
            let schema = root_cause_schema(Some(path));
            assert_eq!(excluded(&schema), path);
            assert!(!schema.chars().any(char::is_control), "{path:?}");
        }
    }

    /// One argument of an exec holds 131,071 bytes and a NUL; the longest
    /// path is 4,095 bytes, every one a control character of 6 bytes when
    /// escaped.
    #[test]
    fn root_cause_schema_fits_one_argument() {
        assert_eq!(ROOT_CAUSE_SCHEMA.len(), 1_050);
        let longest = root_cause_schema(Some(&"\u{1}".repeat(4_095)));
        assert_eq!(longest.len(), 1_050 + 19 + 6 * 4_095);
        assert_eq!(longest.len(), 25_639);
        assert!(longest.len() <= 131_071);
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

    /// The structured output of `kind` with the members given as JSON.
    fn env(kind: &str, config: &str, suites: &str, question: &str) -> Value {
        let mut object = Object::new();
        object.insert("kind", kind);
        object.insert("config", config);
        object.insert("suites", json(suites));
        object.insert("question", question);
        Value::Object(object)
    }

    fn plans(n: usize) -> String {
        let items: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"name":"s{i}","runner":"vitest"}}"#))
            .collect();
        format!("[{}]", items.join(","))
    }

    fn proposal(config: &str, suites: &str) -> Result<EnvironmentProposal, OutputProblem> {
        environment_proposal(Some(&env("proposal", config, suites, "")))
    }

    fn question(text: &str) -> Result<EnvironmentProposal, OutputProblem> {
        environment_proposal(Some(&env("question", "", "[]", text)))
    }

    const UNIT: &str = r#"[{"name":"unit","runner":"node:test"}]"#;

    /// One plan as JSON text, whatever its strings hold.
    fn one_plan(name: &str, runner: &str) -> String {
        let mut plan = Object::new();
        plan.insert("name", name);
        plan.insert("runner", runner);
        boneli_json::to_string(&Value::Array(vec![Value::Object(plan)])).expect("serialize")
    }

    #[test]
    fn environment_schema_is_json_with_the_adapter_bounds() {
        let value = json(ENVIRONMENT_SCHEMA);
        assert_eq!(
            boneli_json::to_string(&value).expect("serialize"),
            ENVIRONMENT_SCHEMA
        );
        let properties = value.get("properties").expect("properties");
        let number = |v: Option<&Value>| {
            v.and_then(Value::as_number)
                .and_then(boneli_json::Number::as_u64)
                .expect("a bound")
        };
        let config = properties.get("config");
        assert_eq!(
            number(config.and_then(|c| c.get("maxLength"))),
            MAX_PROPOSAL_CONFIG_BYTES as u64
        );
        // The question's bound in characters, 4 bytes each at most in
        // UTF-8: the schema never admits a question over the byte bound.
        let question = properties.get("question");
        assert_eq!(
            number(question.and_then(|q| q.get("maxLength"))),
            MAX_QUESTION_CHARS as u64
        );
        const { assert!(MAX_QUESTION_CHARS * 4 == MAX_QUESTION_BYTES) };
        // One closed variant per kind, with no combinator at the root
        // (D11): `if` the kind is `proposal`, `then` a configuration that
        // is not blank, 1 or more plans and an empty question, `else` an
        // empty configuration, no plans and a question that is not blank.
        let kind = value
            .get("if")
            .and_then(|i| i.get("properties"))
            .and_then(|p| p.get("kind"))
            .and_then(|k| k.get("const"))
            .and_then(Value::as_str);
        assert_eq!(kind, Some("proposal"));
        let branch = |name: &str, member: &str, keyword: &str| {
            value
                .get(name)
                .and_then(|b| b.get("properties"))
                .and_then(|p| p.get(member))
                .and_then(|m| m.get(keyword))
                .cloned()
        };
        let one = Some(Value::from(1u64));
        let zero = Some(Value::from(0u64));
        let not_blank = Some(Value::from(NOT_BLANK_PATTERN));
        assert_eq!(branch("then", "config", "minLength"), one);
        assert_eq!(branch("then", "config", "pattern"), not_blank);
        assert_eq!(branch("then", "suites", "minItems"), one);
        assert_eq!(branch("then", "question", "maxLength"), zero);
        assert_eq!(branch("else", "config", "maxLength"), zero);
        assert_eq!(branch("else", "suites", "maxItems"), zero);
        assert_eq!(branch("else", "question", "minLength"), one);
        assert_eq!(branch("else", "question", "pattern"), not_blank);
        for combinator in ["oneOf", "anyOf", "allOf"] {
            assert!(value.get(combinator).is_none(), "{combinator}");
        }
        let suites = properties.get("suites").expect("suites");
        assert_eq!(number(suites.get("maxItems")), MAX_BUILD_SUITES as u64);
        let item = suites.get("items").expect("items");
        assert_eq!(
            item.get("additionalProperties").and_then(Value::as_bool),
            Some(false)
        );
        let item_props = item.get("properties").expect("item properties");
        assert_eq!(
            item_props
                .get("name")
                .and_then(|n| n.get("pattern"))
                .and_then(Value::as_str),
            Some("^[a-z0-9-]{1,63}$")
        );
        assert_eq!(
            number(item_props.get("runner").and_then(|r| r.get("maxLength"))),
            MAX_BUILD_NAME_BYTES as u64
        );
        assert_eq!(
            value.get("additionalProperties").and_then(Value::as_bool),
            Some(false)
        );
        // The schema's own name for the plan member, never `plant_dir`:
        // the runner places the planted files (ADR-072, D13).
        assert!(!ENVIRONMENT_SCHEMA.contains("plant_dir"));
    }

    /// The code points JavaScript's `\p{White_Space}` and
    /// `\p{Default_Ignorable_Code_Point}` hold, as ranges, measured with
    /// Node 22.22.2 (Unicode 17.0) for review run 2 of PR #275: every code
    /// point outside the surrogates tested against
    /// [`NOT_BLANK_PATTERN`] compiled with the `u` flag, as Ajv 8 compiles
    /// a `pattern`. T13 checks the pinned claude's engine on the cases of
    /// the review.
    const JS_BLANK: [(u32, u32); 23] = [
        (0x9, 0xD),
        (0x20, 0x20),
        (0x85, 0x85),
        (0xA0, 0xA0),
        (0xAD, 0xAD),
        (0x34F, 0x34F),
        (0x61C, 0x61C),
        (0x115F, 0x1160),
        (0x1680, 0x1680),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x2000, 0x200F),
        (0x2028, 0x202F),
        (0x205F, 0x206F),
        (0x3000, 0x3000),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0FFF),
    ];

    /// What [`NOT_BLANK_PATTERN`] says of `text` in JavaScript: it matches
    /// when one character is outside both properties.
    fn js_not_blank(text: &str) -> bool {
        text.chars().any(|c| {
            let code = u32::from(c);
            !JS_BLANK.iter().any(|&(a, b)| a <= code && code <= b)
        })
    }

    /// Review run 2 of PR #275: the schema's rule for a text that is not
    /// blank is the domain's `is_blank`, for every code point and on a
    /// table of strings, so claude's own check refuses every text the
    /// adapter would.
    #[test]
    fn environment_schema_blank_rule_is_is_blank() {
        assert_eq!(
            NOT_BLANK_PATTERN,
            r"[^\p{White_Space}\p{Default_Ignorable_Code_Point}]"
        );
        // The code points the two tell apart: none.
        let disagreeing: Vec<u32> = (0..=0x10_FFFFu32)
            .filter_map(char::from_u32)
            .filter(|c| {
                let text = c.to_string();
                js_not_blank(&text) != !is_blank(&text)
            })
            .map(u32::from)
            .collect();
        assert_eq!(disagreeing, Vec::<u32>::new());
        for (text, blank) in [
            ("", true),
            (" \t\n", true),
            ("\u{85}", true),
            ("\u{200B}", true),
            ("\u{AD}", true),
            ("\u{3164}", true),
            ("\u{E0041}", true),
            ("\u{FEFF}\u{2060}\u{180E}", true),
            ("a", false),
            ("é", false),
            ("\u{200B}x", false),
            (" ?", false),
            ("\u{1}", false),
        ] {
            assert_eq!(is_blank(text), blank, "{text:?}");
            assert_eq!(js_not_blank(text), !blank, "{text:?}");
        }
    }

    /// The adapter's bounds are the build's, or stricter where the build
    /// keeps more than the adapter reads (the question).
    #[test]
    fn environment_bounds_match_the_build() {
        assert_eq!(
            MAX_PROPOSAL_CONFIG_BYTES,
            boneli_app::MAX_ADOPTED_CONFIG_BYTES
        );
        assert_eq!(MAX_BUILD_SUITES, 16);
        assert_eq!(MAX_BUILD_NAME_BYTES, 63);
        const { assert!(MAX_QUESTION_BYTES < boneli_app::MAX_DETAIL_BYTES) };
    }

    #[test]
    fn environment_output_reads_a_proposal_and_a_question() {
        assert_eq!(
            proposal("name = \"app\"\n", UNIT),
            Ok(EnvironmentProposal::Config {
                bytes: b"name = \"app\"\n".to_vec(),
                suites: vec![SuitePlan {
                    suite: "unit".to_owned(),
                    runner: "node:test".to_owned(),
                }],
            })
        );
        assert_eq!(
            question("Which image runs Node 20?"),
            Ok(EnvironmentProposal::Question {
                text: "Which image runs Node 20?".to_owned()
            })
        );
        assert_eq!(environment_proposal(None), Err(OutputProblem::Missing));
        assert!(environment_proposal(Some(&json("[]"))).is_err());
    }

    /// Edge case: `config` of 262,144 bytes accepted, 262,145 refused;
    /// `question` of 4,096 bytes accepted, 4,097 refused. Bytes, not
    /// characters: a configuration of two-byte characters is held to the
    /// same byte count.
    #[test]
    fn environment_output_bounds() {
        let at = "a".repeat(MAX_PROPOSAL_CONFIG_BYTES);
        assert!(proposal(&at, UNIT).is_ok());
        assert_eq!(
            proposal(&format!("{at}a"), UNIT),
            Err(OutputProblem::TooLong {
                at: "config".to_owned(),
                length: MAX_PROPOSAL_CONFIG_BYTES + 1,
                max: MAX_PROPOSAL_CONFIG_BYTES,
            })
        );
        let wide = "é".repeat(MAX_PROPOSAL_CONFIG_BYTES / 2);
        assert!(proposal(&wide, UNIT).is_ok());
        assert!(proposal(&format!("{wide}a"), UNIT).is_err());
        let q = "q".repeat(MAX_QUESTION_BYTES);
        assert!(question(&q).is_ok());
        assert_eq!(
            question(&format!("{q}?")),
            Err(OutputProblem::TooLong {
                at: "question".to_owned(),
                length: MAX_QUESTION_BYTES + 1,
                max: MAX_QUESTION_BYTES,
            })
        );
        let wide = "€".repeat(MAX_QUESTION_BYTES / 3);
        assert!(question(&format!("{wide}a")).is_ok());
        assert!(question(&format!("{wide}ab")).is_err());
    }

    /// Edge case: a proposal with a question, a question with a
    /// configuration or plans, and an unknown kind are refused.
    #[test]
    fn environment_output_exclusive() {
        assert_eq!(
            environment_proposal(Some(&env("proposal", "x = 1\n", UNIT, "Why?"))),
            Err(OutputProblem::NotEmpty {
                at: "question".to_owned()
            })
        );
        assert_eq!(
            environment_proposal(Some(&env("question", "x = 1\n", "[]", "Why?"))),
            Err(OutputProblem::NotEmpty {
                at: "config".to_owned()
            })
        );
        assert_eq!(
            environment_proposal(Some(&env("question", "", UNIT, "Why?"))),
            Err(OutputProblem::NotEmpty {
                at: "suites".to_owned()
            })
        );
        for kind in ["Proposal", "both", ""] {
            assert_eq!(
                environment_proposal(Some(&env(kind, "", "[]", "Why?"))),
                Err(OutputProblem::Kind),
                "{kind:?}"
            );
        }
        let mut extra = env("question", "", "[]", "Why?");
        if let Value::Object(o) = &mut extra {
            o.insert("egress", "registry.npmjs.org:443");
        }
        assert_eq!(
            environment_proposal(Some(&extra)),
            Err(OutputProblem::Shape {
                at: "structured_output.egress".to_owned()
            })
        );
    }

    /// Review run 1 of PR #275, finding 2: the plans go to the build as
    /// the model wrote them, whatever their count, names and runners. The
    /// build's `Check` refuses a plan it cannot plant (more than 16, a
    /// name over 63 bytes, a suite without a plan or with two, a suite the
    /// configuration lacks, a runner it has no templates for) and hands
    /// the refusal back to the agent for another attempt (ADR-072, D9 and
    /// D13); refusing it here would end the build. Each plan must still be
    /// an object of exactly `name` and `runner`, both strings.
    #[test]
    fn environment_output_suites() {
        let given = |suites: &str| -> Vec<(String, String)> {
            match proposal("x = 1\n", suites) {
                Ok(EnvironmentProposal::Config { suites, .. }) => {
                    suites.into_iter().map(|p| (p.suite, p.runner)).collect()
                }
                other => panic!("{suites}: {other:?}"),
            }
        };
        assert_eq!(given("[]"), Vec::new());
        assert_eq!(given(&plans(MAX_BUILD_SUITES + 1)).len(), 17);
        assert_eq!(given(&plans(MAX_BUILD_SUITES)).len(), 16);
        assert_eq!(
            given(r#"[{"name":"unit","runner":"vitest"},{"name":"unit","runner":"node:test"}]"#),
            vec![
                ("unit".to_owned(), "vitest".to_owned()),
                ("unit".to_owned(), "node:test".to_owned())
            ]
        );
        let long = "a".repeat(MAX_BUILD_NAME_BYTES);
        for (name, runner) in [
            ("unit".to_owned(), "jest".to_owned()),
            ("unit".to_owned(), "vitest\u{200B}".to_owned()),
            ("unit".to_owned(), String::new()),
            ("my-suite".to_owned(), "vitest".to_owned()),
            (long.clone(), "vitest".to_owned()),
            (format!("{long}a"), "vitest".to_owned()),
            (String::new(), "vitest".to_owned()),
            ("Unit".to_owned(), "vitest".to_owned()),
            ("unité".to_owned(), "x".repeat(64)),
        ] {
            assert_eq!(
                given(&one_plan(&name, &runner)),
                vec![(name.clone(), runner.clone())],
                "{name:?} {runner:?}"
            );
        }
        assert_eq!(
            proposal(
                "x = 1\n",
                r#"[{"name":"unit","runner":"vitest","weight":1}]"#
            ),
            Err(OutputProblem::Shape {
                at: "suites[0].weight".to_owned()
            })
        );
        assert_eq!(
            proposal("x = 1\n", r#"[{"name":"unit"}]"#),
            Err(OutputProblem::Shape {
                at: "suites[0].runner".to_owned()
            })
        );
        assert_eq!(
            proposal("x = 1\n", r#"[{"name":7,"runner":"vitest"}]"#),
            Err(OutputProblem::Shape {
                at: "suites[0].name".to_owned()
            })
        );
        assert_eq!(
            proposal("x = 1\n", r#"["unit"]"#),
            Err(OutputProblem::Shape {
                at: "suites[0]".to_owned()
            })
        );
    }

    /// Part 5 removed `plant_dir` (ADR-072, D13): a plan that still names
    /// one is a member the schema lacks.
    #[test]
    fn environment_output_has_no_plant_dir() {
        assert_eq!(
            proposal(
                "x = 1\n",
                r#"[{"name":"unit","runner":"vitest","plant_dir":"src"}]"#
            ),
            Err(OutputProblem::Shape {
                at: "suites[0].plant_dir".to_owned()
            })
        );
    }

    /// Edge case: a blank or zero-width-only configuration or question is
    /// refused.
    #[test]
    fn environment_output_blank() {
        for blank in ["", " \n", "\u{200B}", "\u{3164}"] {
            assert_eq!(
                proposal(blank, UNIT),
                Err(OutputProblem::Blank {
                    at: "config".to_owned()
                }),
                "{blank:?}"
            );
            assert_eq!(
                question(blank),
                Err(OutputProblem::Blank {
                    at: "question".to_owned()
                }),
                "{blank:?}"
            );
        }
    }

    fn guess(text: &str) -> Result<Vec<String>, OutputProblem> {
        guessed_paths(Some(&json(text)))
    }

    fn number(value: &Value, key: &str) -> usize {
        value
            .get(key)
            .and_then(Value::as_number)
            .and_then(|n| n.as_u64())
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or_else(|| panic!("{key}"))
    }

    /// The schema is the domain's bounds: at most `MAX_GUESSED_PATHS`
    /// entries, each of at most `MAX_GUESSED_PATH_CHARS` characters, which
    /// four bytes each keep within `MAX_GUESSED_PATH_BYTES`.
    #[test]
    fn guess_schema_holds_the_domain_bounds() {
        let value = json(GUESS_SCHEMA);
        assert_eq!(
            boneli_json::to_string(&value).expect("serialize"),
            GUESS_SCHEMA
        );
        assert_eq!(
            value.get("additionalProperties").and_then(Value::as_bool),
            Some(false)
        );
        let required: Vec<&str> = value
            .get("required")
            .and_then(Value::as_array)
            .expect("required")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(required, ["paths"]);
        let paths = value
            .get("properties")
            .and_then(|p| p.get("paths"))
            .expect("paths");
        assert_eq!(number(paths, "minItems"), 1);
        assert_eq!(number(paths, "maxItems"), MAX_GUESSED_PATHS);
        let items = paths.get("items").expect("items");
        assert_eq!(items.get("type").and_then(Value::as_str), Some("string"));
        assert_eq!(number(items, "minLength"), 1);
        assert_eq!(number(items, "maxLength"), MAX_GUESSED_PATH_CHARS);
        const { assert!(MAX_GUESSED_PATH_CHARS * 4 <= MAX_GUESSED_PATH_BYTES) };
        assert_eq!(MAX_GUESSED_PATH_CHARS, 1_023);
    }

    /// Edge case (plan, `guess_output_rules`): a missing output, one that
    /// is not an object, an extra or missing member and an entry that is
    /// not a string fail; the domain judges the rest as given.
    #[test]
    fn guess_output_rules() {
        assert_eq!(
            guess(r#"{"paths":["lib/sum.js","./lib/a.js"]}"#),
            Ok(vec!["lib/sum.js".to_owned(), "./lib/a.js".to_owned()])
        );
        // The count and the per-path rules are the domain's.
        assert_eq!(guess(r#"{"paths":[]}"#), Ok(Vec::new()));
        assert_eq!(
            guess(r#"{"paths":[" lib/sum.js","lib//a.js"]}"#),
            Ok(vec![" lib/sum.js".to_owned(), "lib//a.js".to_owned()])
        );
        assert_eq!(guessed_paths(None), Err(OutputProblem::Missing));
        for (text, at) in [
            (r#"["lib/sum.js"]"#, "structured_output"),
            (r#"{"paths":["a.js"],"why":"x"}"#, "structured_output.why"),
            ("{}", "structured_output.paths"),
            (r#"{"paths":"lib/sum.js"}"#, "paths"),
            (r#"{"paths":["a.js",1]}"#, "paths[1]"),
            (r#"{"paths":[null]}"#, "paths[0]"),
            (r#"{"paths":[["lib/sum.js"]]}"#, "paths[0]"),
        ] {
            assert_eq!(
                guess(text),
                Err(OutputProblem::Shape { at: at.to_owned() }),
                "{text}"
            );
        }
    }

    /// Edge case (ADR-115, D2; review run 3 of #360 part 1): an entry over
    /// 4,095 bytes fails the job, also when it holds a truth path, which
    /// the domain would read as a hit before its own length rule; the
    /// bound is inclusive and counts bytes, not characters.
    #[test]
    fn guess_entry_bytes_bound_is_inclusive() {
        let longest = "a".repeat(MAX_GUESSED_PATH_BYTES);
        assert_eq!(
            guess(&format!(r#"{{"paths":["{longest}"]}}"#)),
            Ok(vec![longest])
        );
        let over = format!("lib/sum.js {}", "a".repeat(MAX_GUESSED_PATH_BYTES - 10));
        assert_eq!(over.len(), MAX_GUESSED_PATH_BYTES + 1);
        let mut wide = "a".repeat(MAX_GUESSED_PATH_BYTES - 3);
        wide.push('\u{1F600}');
        assert_eq!(wide.len(), MAX_GUESSED_PATH_BYTES + 1);
        for (entry, index) in [(over, 0), (wide, 1)] {
            let text = if index == 0 {
                format!(r#"{{"paths":["{entry}"]}}"#)
            } else {
                format!(r#"{{"paths":["lib/a.js","{entry}"]}}"#)
            };
            assert_eq!(
                guess(&text),
                Err(OutputProblem::TooLong {
                    at: format!("paths[{index}]"),
                    length: MAX_GUESSED_PATH_BYTES + 1,
                    max: MAX_GUESSED_PATH_BYTES,
                })
            );
        }
    }

    /// Edge case (ADR-115, D2; review run 1 of #360 part 2): the adapter
    /// counts no runs, since only the domain knows whether an entry names
    /// a truth path, so a list in one entry, a line-referenced answer, a
    /// route path and more than five entries all reach `judge_guess` as
    /// given; the domain's own tests pin what it makes of each.
    #[test]
    fn a_guess_reaches_the_domain_whatever_its_runs() {
        for (text, count) in [
            (
                r#"{"paths":["a.js, b.js, c.js, d.js, e.js, lib/sum.js"]}"#,
                1,
            ),
            (r#"{"paths":["a.js b.js c.js","d.js e.js lib/sum.js"]}"#, 2),
            (
                r#"{"paths":["a.js","b.js","c.js","d.js","e.js","lib/sum.js"]}"#,
                6,
            ),
            (
                r#"{"paths":["lib/sum.js:12","b.js","c.js","d.js","e.js"]}"#,
                5,
            ),
            (
                r#"{"paths":["apps/web/app/(booking-page-wrapper)/[user]/[type]/page.tsx"]}"#,
                1,
            ),
            (
                r#"{"paths":["apps/web/pages/[user]/[type].tsx","apps/web/lib/x.ts"]}"#,
                2,
            ),
        ] {
            assert_eq!(guess(text).map(|p| p.len()), Ok(count), "{text}");
        }
        let many: Vec<String> = (0..300).map(|i| format!("f{i}.js")).collect();
        let text = format!(r#"{{"paths":["{}"]}}"#, many.join(" "));
        assert_eq!(guess(&text).map(|p| p.len()), Ok(1));
    }
}
