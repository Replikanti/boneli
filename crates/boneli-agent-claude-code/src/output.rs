//! The structured output of the jobs that answer with one: triage, root
//! cause (ADR-053, D1) and the environment job (ADR-072, D11).
//!
//! Claude Code validates `structured_output` against the schema passed
//! with `--json-schema`, but that check runs in the pod, so it is not
//! trusted: [`triage_verdict`], [`root_cause`] and
//! [`environment_proposal`] check every rule again, and the domain's blank
//! rule on top.

use std::collections::BTreeSet;
use std::fmt;

use boneli_app::{EnvironmentProposal, MAX_BUILD_NAME_BYTES, MAX_BUILD_SUITES};
use boneli_domain::values::is_blank;
use boneli_domain::{Citation, CommitSha, SuitePlan, TriageVerdict};
use boneli_json::{Object, Value};

/// The schema of the triage job's `structured_output`: a verdict, and the
/// questions for the reporter, none when it is `ready`.
pub const TRIAGE_SCHEMA: &str = r#"{"type":"object","properties":{"verdict":{"type":"string","enum":["ready","needs_information"]},"questions":{"type":"array","items":{"type":"string","minLength":1}}},"required":["verdict","questions"],"additionalProperties":false}"#;

/// The schema of the root-cause job's `structured_output`: the analysis and
/// its citations into the base commit, each a repository-relative path, a
/// 1-based line and the quoted text. The commit is the request's base and
/// is set by the adapter, not by the model.
pub const ROOT_CAUSE_SCHEMA: &str = r#"{"type":"object","properties":{"analysis":{"type":"string","minLength":1},"citations":{"type":"array","items":{"type":"object","properties":{"path":{"type":"string","minLength":1},"line":{"type":"integer","minimum":1,"maximum":4294967295},"quote":{"type":"string","minLength":1}},"required":["path","line","quote"],"additionalProperties":false}}},"required":["analysis","citations"],"additionalProperties":false}"#;

/// The schema of the environment job's `structured_output` (ADR-072,
/// D11): a proposal, a configuration with one plan per suite, or a
/// question for the operator. Every member is required: a proposal has an
/// empty question, a question an empty configuration and no plans. A plan
/// names a suite of the configuration and one of the runners the request
/// offers; where the planted files go is the runner's choice (ADR-072,
/// D13). The bounds are the adapter's, in characters where the schema
/// counts characters; [`environment_proposal`] checks them again in bytes.
pub const ENVIRONMENT_SCHEMA: &str = r#"{"type":"object","properties":{"kind":{"type":"string","enum":["proposal","question"]},"config":{"type":"string","maxLength":262144},"suites":{"type":"array","maxItems":16,"items":{"type":"object","properties":{"name":{"type":"string","pattern":"^[a-z0-9-]{1,63}$"},"runner":{"type":"string","minLength":1,"maxLength":63}},"required":["name","runner"],"additionalProperties":false}},"question":{"type":"string","maxLength":4096}},"required":["kind","config","suites","question"],"additionalProperties":false}"#;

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
    /// A proposal with no plan or with more than `MAX_BUILD_SUITES`.
    SuiteCount {
        /// How many plans it has.
        count: usize,
    },
    /// A suite name that is not 1 to 63 bytes of `a-z`, `0-9` and `-`, the
    /// replica format's suite name.
    SuiteName {
        /// The member path.
        at: String,
    },
    /// A suite named by an earlier plan too.
    DuplicateSuite {
        /// The member path.
        at: String,
    },
    /// A runner the request does not offer, byte for byte.
    UnknownRunner {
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
            OutputProblem::SuiteCount { count } => write!(
                f,
                "structured_output has {count} suite plans, not 1 to {MAX_BUILD_SUITES}"
            ),
            OutputProblem::SuiteName { at } => write!(
                f,
                "structured_output's {at} is not 1 to {MAX_BUILD_NAME_BYTES} bytes of a-z, 0-9 and -"
            ),
            OutputProblem::DuplicateSuite { at } => {
                write!(f, "structured_output's {at} names a suite an earlier plan names")
            }
            OutputProblem::UnknownRunner { at } => write!(
                f,
                "structured_output's {at} is not one of the runners the request offers"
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

/// The environment job's proposal in `output`, checked against every rule
/// of [`ENVIRONMENT_SCHEMA`] again, in bytes (ADR-072, D11): exactly the
/// four members; `kind` `proposal` or `question`; a proposal's
/// configuration not blank and at most [`MAX_PROPOSAL_CONFIG_BYTES`], 1 to
/// `MAX_BUILD_SUITES` plans, each with exactly `name` and `runner`, the
/// name 1 to 63 bytes of `a-z`, `0-9` and `-` and named by no earlier
/// plan, the runner one of `runners` byte for byte, and its question
/// empty; a question not blank and at most [`MAX_QUESTION_BYTES`], with an
/// empty configuration and no plans.
pub fn environment_proposal(
    output: Option<&Value>,
    runners: &[String],
) -> Result<EnvironmentProposal, OutputProblem> {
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
            if items.is_empty() || items.len() > MAX_BUILD_SUITES {
                return Err(OutputProblem::SuiteCount { count: items.len() });
            }
            let mut seen = BTreeSet::new();
            let mut suites = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let at = format!("suites[{i}]");
                let plan = exact_object(item, &at, &["name", "runner"])?;
                let name_at = format!("{at}.name");
                let name = string(plan, "name", &name_at)?;
                if !suite_name(name) {
                    return Err(OutputProblem::SuiteName { at: name_at });
                }
                if !seen.insert(name) {
                    return Err(OutputProblem::DuplicateSuite { at: name_at });
                }
                let runner_at = format!("{at}.runner");
                let runner = string(plan, "runner", &runner_at)?;
                if !runners.iter().any(|r| r == runner) {
                    return Err(OutputProblem::UnknownRunner { at: runner_at });
                }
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

/// The replica format's suite name: 1 to [`MAX_BUILD_NAME_BYTES`] bytes of
/// `a-z`, `0-9` and `-` (ADR-058). A plan names a suite of the
/// configuration, so a name outside it could never match one.
fn suite_name(name: &str) -> bool {
    (1..=MAX_BUILD_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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

    fn runners() -> Vec<String> {
        vec!["node:test".to_owned(), "vitest".to_owned()]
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
        environment_proposal(Some(&env("proposal", config, suites, "")), &runners())
    }

    fn question(text: &str) -> Result<EnvironmentProposal, OutputProblem> {
        environment_proposal(Some(&env("question", "", "[]", text)), &runners())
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
        let question = properties.get("question");
        assert_eq!(
            number(question.and_then(|q| q.get("maxLength"))),
            MAX_QUESTION_BYTES as u64
        );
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
        assert_eq!(
            environment_proposal(None, &runners()),
            Err(OutputProblem::Missing)
        );
        assert!(environment_proposal(Some(&json("[]")), &runners()).is_err());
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
            environment_proposal(Some(&env("proposal", "x = 1\n", UNIT, "Why?")), &runners()),
            Err(OutputProblem::NotEmpty {
                at: "question".to_owned()
            })
        );
        assert_eq!(
            environment_proposal(Some(&env("question", "x = 1\n", "[]", "Why?")), &runners()),
            Err(OutputProblem::NotEmpty {
                at: "config".to_owned()
            })
        );
        assert_eq!(
            environment_proposal(Some(&env("question", "", UNIT, "Why?")), &runners()),
            Err(OutputProblem::NotEmpty {
                at: "suites".to_owned()
            })
        );
        for kind in ["Proposal", "both", ""] {
            assert_eq!(
                environment_proposal(Some(&env(kind, "", "[]", "Why?")), &runners()),
                Err(OutputProblem::Kind),
                "{kind:?}"
            );
        }
        let mut extra = env("question", "", "[]", "Why?");
        if let Value::Object(o) = &mut extra {
            o.insert("egress", "registry.npmjs.org:443");
        }
        assert_eq!(
            environment_proposal(Some(&extra), &runners()),
            Err(OutputProblem::Shape {
                at: "structured_output.egress".to_owned()
            })
        );
    }

    /// Edge case: 0 or 17 plans, a duplicate suite, a runner not offered
    /// byte for byte, and suite names outside the format's grammar are
    /// refused; 16 plans and a 63-byte name pass.
    #[test]
    fn environment_output_suites() {
        assert_eq!(
            proposal("x = 1\n", "[]"),
            Err(OutputProblem::SuiteCount { count: 0 })
        );
        assert_eq!(
            proposal("x = 1\n", &plans(MAX_BUILD_SUITES + 1)),
            Err(OutputProblem::SuiteCount { count: 17 })
        );
        let Ok(EnvironmentProposal::Config { suites, .. }) =
            proposal("x = 1\n", &plans(MAX_BUILD_SUITES))
        else {
            panic!("16 plans");
        };
        assert_eq!(suites.len(), 16);
        assert_eq!(
            proposal(
                "x = 1\n",
                r#"[{"name":"unit","runner":"vitest"},{"name":"unit","runner":"node:test"}]"#
            ),
            Err(OutputProblem::DuplicateSuite {
                at: "suites[1].name".to_owned()
            })
        );
        for runner in ["jest", "node:test ", "Vitest", "vitest\u{200B}", ""] {
            assert_eq!(
                proposal("x = 1\n", &one_plan("unit", runner)),
                Err(OutputProblem::UnknownRunner {
                    at: "suites[0].runner".to_owned()
                }),
                "{runner:?}"
            );
        }
        let long = "a".repeat(MAX_BUILD_NAME_BYTES);
        assert!(proposal("x = 1\n", &one_plan(&long, "vitest")).is_ok());
        for name in [
            format!("{long}a"),
            String::new(),
            "Unit".to_owned(),
            "unit ".to_owned(),
            "un_it".to_owned(),
            "unité".to_owned(),
        ] {
            assert_eq!(
                proposal("x = 1\n", &one_plan(&name, "vitest")),
                Err(OutputProblem::SuiteName {
                    at: "suites[0].name".to_owned()
                }),
                "{name:?}"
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
}
