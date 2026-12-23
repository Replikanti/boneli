//! The stream-json reader: Claude Code's stdout, one JSON object per line,
//! read strictly, redacted, and the result message taken from its last
//! line (ADR-053, D1 and D3).
//!
//! Every line is untrusted model output. It is parsed with boneli-json
//! under [`line_limits`], every decoded string and key is redacted, and it
//! is written again deterministically (ADR-008), so the stored transcript
//! holds the redacted value, not the bytes Claude Code printed. The first
//! line that breaks a rule ends the reading; the lines before it are kept,
//! so a failed job can still be diagnosed.

use std::fmt;

use boneli_json::{ErrorKind, Limits, MAX_DEPTH, Number, Value};

use crate::cost::micro_usd;
use crate::credential::Redactor;

/// The most values one line may hold (`Limits::max_values`): 1,048,576.
/// A parsed value takes at most 56 bytes on 64-bit, an object member's
/// `(String, Value)`, so a line costs at most 58,720,256 bytes beyond its
/// own bytes (pinned by `value_size_is_bounded`).
pub const MAX_LINE_VALUES: usize = 1_048_576;

/// The limits of one line: `max_bytes` is the exec's `output_bytes` (a
/// line cannot be longer than its stream, which is already in memory),
/// `max_depth` is `boneli_json::MAX_DEPTH` (512, stack-safe per ADR-008
/// D6), and `max_values` is [`MAX_LINE_VALUES`].
pub fn line_limits(output_bytes: u64) -> Limits {
    let max_bytes = usize::try_from(output_bytes).unwrap_or(usize::MAX).max(1);
    // Every argument is within `Limits::new`'s rules: none is zero and the
    // depth is `MAX_DEPTH` itself.
    match Limits::new(max_bytes, MAX_DEPTH, MAX_LINE_VALUES) {
        Ok(limits) => limits,
        Err(_) => unreachable!("line limits are valid by construction"),
    }
}

/// What was wrong with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFault {
    /// An empty line.
    Empty,
    /// Not JSON under the line limits: the parser's error kind (non-UTF-8,
    /// a duplicate key, too long, too deep, ...).
    Json(ErrorKind),
    /// Not an object, or no `type` member, or a `type` that is not a
    /// string.
    Type,
    /// A result message without a string `subtype` and a boolean
    /// `is_error`.
    MalformedResult,
    /// A second result message.
    SecondResult,
    /// A line after the result message.
    AfterResult,
    /// The last line has no `\n`.
    Unterminated,
    /// A line of the placeholders' type [`WITHHELD_TYPE`]: only the reader
    /// writes such lines, so one from stdout is a forgery.
    Placeholder,
}

/// The first line that broke a rule, 1-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineProblem {
    /// Its number.
    pub line: u64,
    /// What was wrong.
    pub fault: LineFault,
}

impl fmt::Display for LineProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stream-json line {}: ", self.line)?;
        match self.fault {
            LineFault::Empty => f.write_str("empty line"),
            LineFault::Json(kind) => write!(f, "not JSON ({kind:?})"),
            LineFault::Type => f.write_str("not an object with a string type"),
            LineFault::MalformedResult => {
                f.write_str("result without a string subtype and a boolean is_error")
            }
            LineFault::SecondResult => f.write_str("a second result message"),
            LineFault::AfterResult => f.write_str("a line after the result message"),
            LineFault::Unterminated => f.write_str("the last line has no newline"),
            LineFault::Placeholder => f.write_str("a line of the placeholder type"),
        }
    }
}

/// One model's entry of the result's `modelUsage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelUsage {
    /// The model's name, the member's key.
    pub model: String,
    /// `inputTokens`, if an unsigned integer.
    pub input_tokens: Option<u64>,
    /// `outputTokens`, if an unsigned integer.
    pub output_tokens: Option<u64>,
    /// `cacheReadInputTokens`, if an unsigned integer.
    pub cache_read_input_tokens: Option<u64>,
    /// `cacheCreationInputTokens`, if an unsigned integer.
    pub cache_creation_input_tokens: Option<u64>,
    /// `webSearchRequests` as given; [`ModelUsage::web_search_used`]
    /// reads it.
    pub web_search_requests: Option<Value>,
    /// `costUSD`, if a number.
    pub cost_usd: Option<Number>,
    /// `costBasis`, if a string.
    pub cost_basis: Option<String>,
}

impl ModelUsage {
    /// Whether the model ran a server-side web search, which bypasses the
    /// egress proxy (ADR-053, D4). Fail closed: anything but an absent
    /// member or the integer 0 counts as used.
    pub fn web_search_used(&self) -> bool {
        match &self.web_search_requests {
            None => false,
            Some(value) => value.as_number().and_then(Number::as_u64) != Some(0),
        }
    }
}

/// Whether a job with this `modelUsage` was answered by `model` alone: one
/// entry, named `model` byte for byte. An alias is reported under the id
/// claude resolved it to, and after a fallback a second model stands beside
/// the first, so either fails; so does a usage that names no model. The one
/// rule for a job whose result counts for one model: the contamination
/// probe's (ADR-115, D6) and those of a benchmark round (ADR-119, D8).
pub fn only_model(usage: &[ModelUsage], model: &str) -> bool {
    matches!(usage, [only] if only.model == model)
}

/// The result message: the last line of a complete transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultMessage {
    /// `subtype`: `success`, `error_max_turns`, `error_max_budget_usd`,
    /// `error_during_execution`, ...
    pub subtype: String,
    /// `is_error`.
    pub is_error: bool,
    /// `num_turns`, if an unsigned integer.
    pub num_turns: Option<u64>,
    /// `total_cost_usd`, if a number.
    pub total_cost_usd: Option<Number>,
    /// `modelUsage`, one entry per member that is an object.
    pub model_usage: Vec<ModelUsage>,
    /// How many entries `permission_denials` has; 0 when absent.
    pub permission_denials: usize,
    /// `structured_output`, if present.
    pub structured_output: Option<Value>,
    /// `errors`, its string elements.
    pub errors: Vec<String>,
    /// `api_error_status`, if an unsigned integer: the HTTP status of the
    /// API error that ended the turn.
    pub api_error_status: Option<u64>,
}

/// The model an assistant message names when claude wrote it itself, for
/// example to show an API error.
const SYNTHETIC_MODEL: &str = "<synthetic>";

/// The subtype whose costs may be zeroed (ADR-053, D1): its cost is
/// unknown.
pub const CRASH_SUBTYPE: &str = "error_during_execution";

impl ResultMessage {
    /// The cost the job ran up, in micro-USD, when it is known: a
    /// convertible `total_cost_usd`, no `costBasis` of `unknown` on any
    /// model, and a subtype other than [`CRASH_SUBTYPE`].
    pub fn known_cost(&self) -> Option<u64> {
        if self.subtype == CRASH_SUBTYPE
            || self
                .model_usage
                .iter()
                .any(|m| m.cost_basis.as_deref() == Some("unknown"))
        {
            return None;
        }
        micro_usd(self.total_cost_usd.as_ref()?).ok()
    }

    fn from_value(value: &Value) -> Option<ResultMessage> {
        let subtype = value.get("subtype")?.as_str()?.to_owned();
        let is_error = value.get("is_error")?.as_bool()?;
        let model_usage = value
            .get("modelUsage")
            .and_then(Value::as_object)
            .map(|models| {
                models
                    .iter()
                    .filter(|(_, usage)| usage.as_object().is_some())
                    .map(|(model, usage)| ModelUsage {
                        model: model.to_owned(),
                        input_tokens: unsigned(usage, "inputTokens"),
                        output_tokens: unsigned(usage, "outputTokens"),
                        cache_read_input_tokens: unsigned(usage, "cacheReadInputTokens"),
                        cache_creation_input_tokens: unsigned(usage, "cacheCreationInputTokens"),
                        web_search_requests: usage.get("webSearchRequests").cloned(),
                        cost_usd: usage.get("costUSD").and_then(Value::as_number).cloned(),
                        cost_basis: usage
                            .get("costBasis")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(ResultMessage {
            subtype,
            is_error,
            num_turns: unsigned(value, "num_turns"),
            total_cost_usd: value
                .get("total_cost_usd")
                .and_then(Value::as_number)
                .cloned(),
            model_usage,
            permission_denials: value
                .get("permission_denials")
                .and_then(Value::as_array)
                .map_or(0, <[Value]>::len),
            structured_output: value.get("structured_output").cloned(),
            errors: value
                .get("errors")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            api_error_status: unsigned(value, "api_error_status"),
        })
    }
}

fn unsigned(value: &Value, key: &str) -> Option<u64> {
    value
        .get(key)
        .and_then(Value::as_number)
        .and_then(Number::as_u64)
}

/// What [`read_transcript`] made of stdout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    /// The redacted lines, each serialized again and ended by `\n`: the
    /// bytes the adapter stores as evidence.
    pub lines: Vec<u8>,
    /// The result message, redacted, if a line held one.
    pub result: Option<ResultMessage>,
    /// Whether a line before the first broken one is an assistant message
    /// of a model.
    pub model_answered: bool,
    /// The first line that broke a rule.
    pub problem: Option<LineProblem>,
    /// Whether the token occurred in stdout: as raw bytes, or in a decoded
    /// string or key of a line. The job then fails.
    pub credential_seen: bool,
    /// The most values a stored line held.
    pub max_line_values: usize,
    /// Lines stored as [`WITHHELD_PLAYBOOK_LINE`] because they still held a
    /// playbook text after redaction and serialization. They do not fail
    /// the job; the adapter records the count.
    pub playbook_lines_withheld: u64,
}

/// What is stored instead of a line that still holds the token after
/// redaction and serialization.
pub const WITHHELD_LINE: &str = r#"{"type":"boneli_withheld","reason":"credential"}"#;

/// What is stored instead of a line that still holds a playbook text, and
/// not the token, after redaction and serialization.
pub const WITHHELD_PLAYBOOK_LINE: &str = r#"{"type":"boneli_withheld","reason":"playbook"}"#;

/// The `type` of [`WITHHELD_LINE`] and [`WITHHELD_PLAYBOOK_LINE`]. A stdout line of this type is the
/// line fault [`LineFault::Placeholder`], so the reader's own
/// placeholders are the only lines of this type in a stored transcript.
pub const WITHHELD_TYPE: &str = "boneli_withheld";

/// Reads `stdout` line by line under `limits`, redacting each line with
/// `redactor`. After the first broken line nothing more is stored, but
/// every later line is still parsed and walked for the token, so a token
/// there fails the job as the credential fault.
pub fn read_transcript(stdout: &[u8], limits: &Limits, redactor: &Redactor) -> Transcript {
    let mut transcript = Transcript {
        lines: Vec::new(),
        result: None,
        model_answered: false,
        problem: None,
        credential_seen: redactor.contains_token(stdout),
        max_line_values: 0,
        playbook_lines_withheld: 0,
    };
    let mut rest = stdout;
    let mut number: u64 = 0;
    while !rest.is_empty() {
        number += 1;
        let (line, terminated) = match rest.iter().position(|&b| b == b'\n') {
            Some(at) => {
                let line = &rest[..at];
                rest = &rest[at + 1..];
                (line, true)
            }
            None => {
                let line = rest;
                rest = &[];
                (line, false)
            }
        };
        if transcript.problem.is_some() {
            scan_line(line, limits, redactor, &mut transcript);
            continue;
        }
        let fault = if terminated {
            read_line(line, limits, redactor, &mut transcript).err()
        } else {
            scan_line(line, limits, redactor, &mut transcript);
            Some(LineFault::Unterminated)
        };
        if let Some(fault) = fault {
            transcript.problem = Some(LineProblem {
                line: number,
                fault,
            });
        }
    }
    transcript
}

/// Looks for the token in the decoded strings and keys of a line after
/// the first broken one, which is not stored: the failure must name the
/// credential whenever the token is in stdout (ADR-053, D3).
fn scan_line(line: &[u8], limits: &Limits, redactor: &Redactor, transcript: &mut Transcript) {
    if let Ok(mut value) = boneli_json::parse(line, limits) {
        transcript.credential_seen |= redactor.redact_value(&mut value).credential > 0;
    }
}

fn read_line(
    line: &[u8],
    limits: &Limits,
    redactor: &Redactor,
    transcript: &mut Transcript,
) -> Result<(), LineFault> {
    if line.is_empty() {
        return Err(LineFault::Empty);
    }
    let mut value = boneli_json::parse(line, limits).map_err(|e| LineFault::Json(e.kind()))?;
    let redactions = redactor.redact_value(&mut value);
    transcript.credential_seen |= redactions.credential > 0;
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or(LineFault::Type)?;
    if kind == WITHHELD_TYPE {
        return Err(LineFault::Placeholder);
    }
    let is_result = kind == "result";
    transcript.model_answered |= kind == "assistant"
        && value
            .get("message")
            .and_then(|message| message.get("model"))
            .and_then(Value::as_str)
            .is_some_and(|model| model != SYNTHETIC_MODEL);
    if transcript.result.is_some() {
        return Err(if is_result {
            LineFault::SecondResult
        } else {
            LineFault::AfterResult
        });
    }
    if is_result {
        transcript.result =
            Some(ResultMessage::from_value(&value).ok_or(LineFault::MalformedResult)?);
    }
    let bytes = boneli_json::to_vec(&value).map_err(|e| LineFault::Json(e.kind()))?;
    // Fail closed: a token the walk cannot reach, such as one that is a
    // number lexeme, keeps the line out of the store.
    // So does a playbook text that redaction made again from parts of
    // another (ADR-053, D3).
    if redactor.contains_token(&bytes) {
        transcript.credential_seen = true;
        transcript.lines.extend_from_slice(WITHHELD_LINE.as_bytes());
    } else if redactor.contains_playbook_text(&bytes) {
        transcript.playbook_lines_withheld += 1;
        transcript
            .lines
            .extend_from_slice(WITHHELD_PLAYBOOK_LINE.as_bytes());
    } else {
        transcript.lines.extend_from_slice(&bytes);
    }
    transcript.lines.push(b'\n');
    transcript.max_line_values = transcript.max_line_values.max(redactions.values);
    Ok(())
}

/// Why a transcript fails its job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranscriptProblem {
    /// The token occurred in stdout.
    Credential,
    /// A line broke a rule.
    Line(LineProblem),
    /// No line held a result message.
    NoResult,
    /// The result reports an error.
    Error {
        /// Its subtype.
        subtype: String,
        /// Its `errors`, redacted.
        errors: Vec<String>,
    },
    /// A model ran a server-side web search.
    WebSearch,
}

impl fmt::Display for TranscriptProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TranscriptProblem::Credential => f.write_str("the credential appeared in the output"),
            TranscriptProblem::Line(problem) => problem.fmt(f),
            TranscriptProblem::NoResult => f.write_str("no result message"),
            TranscriptProblem::Error { subtype, errors } => {
                write!(f, "the result is {subtype}")?;
                if !errors.is_empty() {
                    write!(f, ": {}", errors.join("; "))?;
                }
                Ok(())
            }
            TranscriptProblem::WebSearch => {
                f.write_str("a model ran a server-side web search, outside the egress proxy")
            }
        }
    }
}

/// What a transcript means for its job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// What the job is charged, in micro-USD: the known cost, else `cap`.
    pub charged_micro_usd: u64,
    /// Whether the cost was known.
    pub cost_known: bool,
    /// Why the job fails, if it does; the most serious reason first.
    pub problem: Option<TranscriptProblem>,
}

/// Judges `transcript` with the per-job cap `cap`. A cost is charged as
/// reported when [`ResultMessage::known_cost`] knows it, else as `cap`
/// (no result, any broken line, a crash result, an unknown cost basis or a
/// malformed cost): after a broken line the result may be a forged one,
/// so its cost is not taken. The job fails on the credential, a broken line, no result, an
/// error result, or a web search, in that order.
pub fn judge(transcript: &Transcript, cap: u64) -> Judgement {
    let known = if transcript.problem.is_some() {
        None
    } else {
        transcript
            .result
            .as_ref()
            .and_then(ResultMessage::known_cost)
    };
    let problem = if transcript.credential_seen {
        Some(TranscriptProblem::Credential)
    } else if let Some(problem) = transcript.problem {
        Some(TranscriptProblem::Line(problem))
    } else {
        match &transcript.result {
            None => Some(TranscriptProblem::NoResult),
            Some(result) if result.is_error || result.subtype != "success" => {
                Some(TranscriptProblem::Error {
                    subtype: result.subtype.clone(),
                    errors: result.errors.clone(),
                })
            }
            Some(result) if result.model_usage.iter().any(ModelUsage::web_search_used) => {
                Some(TranscriptProblem::WebSearch)
            }
            Some(_) => None,
        }
    };
    Judgement {
        charged_micro_usd: known.unwrap_or(cap),
        cost_known: known.is_some(),
        problem,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::tests::{holds_part_of, random_token};
    use crate::credential::{Access, OauthToken};
    use crate::invocation::tests::playbooks;

    const CAP: u64 = 1_000_000;

    fn redactor(token: &OauthToken) -> Redactor {
        Redactor::new(&Access::Subscription(token.clone()), &playbooks()).expect("redactor")
    }

    fn read(stdout: &[u8]) -> Transcript {
        read_transcript(stdout, &line_limits(1 << 20), &redactor(&random_token()))
    }

    const INIT: &str = r#"{"type":"system","subtype":"init","tools":["Bash","Read"]}"#;
    const ASSISTANT: &str =
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Reading."}]}}"#;

    fn result_line(subtype: &str, is_error: bool, cost: &str, extra: &str) -> String {
        format!(
            r#"{{"type":"result","subtype":"{subtype}","is_error":{is_error},"num_turns":3,"total_cost_usd":{cost},"modelUsage":{{"claude-haiku":{{"inputTokens":10,"outputTokens":5,"cacheReadInputTokens":0,"cacheCreationInputTokens":0,"webSearchRequests":0,"costUSD":{cost},"costBasis":"api"}}}},"permission_denials":[]{extra}}}"#
        )
    }

    fn stream(lines: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn value_size_is_bounded() {
        assert!(std::mem::size_of::<(String, Value)>() <= 56);
        assert!(std::mem::size_of::<Value>() <= 56);
        assert_eq!(MAX_LINE_VALUES * 56, 58_720_256);
        let limits = line_limits(16 << 20);
        assert_eq!(limits.max_bytes(), 16 << 20);
        assert_eq!(limits.max_depth(), 512);
        assert_eq!(limits.max_values(), 1_048_576);
        assert_eq!(line_limits(0).max_bytes(), 1);
    }

    #[test]
    fn complete_transcript_succeeds_at_its_cost() {
        let result = result_line("success", false, "0.0123455", "");
        let transcript = read(&stream(&[INIT, ASSISTANT, &result]));
        assert_eq!(transcript.problem, None);
        let message = transcript.result.as_ref().expect("result");
        assert_eq!(message.num_turns, Some(3));
        assert_eq!(message.model_usage.len(), 1);
        assert_eq!(message.model_usage[0].model, "claude-haiku");
        assert_eq!(message.model_usage[0].input_tokens, Some(10));
        let judgement = judge(&transcript, CAP);
        assert_eq!(
            judgement,
            Judgement {
                charged_micro_usd: 12_346,
                cost_known: true,
                problem: None
            }
        );
        assert_eq!(transcript.lines, stream(&[INIT, ASSISTANT, &result]));
    }

    #[test]
    fn only_the_named_model_alone_passes() {
        let usage = |models: &[&str]| -> Vec<ModelUsage> {
            let members: Vec<String> = models
                .iter()
                .map(|m| format!(r#""{m}":{{"inputTokens":1}}"#))
                .collect();
            let line = format!(
                r#"{{"type":"result","subtype":"success","is_error":false,"num_turns":1,"total_cost_usd":0,"modelUsage":{{{}}},"permission_denials":[]}}"#,
                members.join(",")
            );
            let read = read(&stream(&[INIT, ASSISTANT, &line]));
            read.result.expect("result").model_usage
        };
        assert!(only_model(&usage(&["model-a"]), "model-a"));
        for models in [
            &[][..],
            &["model-b"],
            &["model-a-20260101"],
            &["Model-a"],
            &["model-a", "model-b"],
            &["model-b", "model-a"],
        ] {
            assert!(!only_model(&usage(models), "model-a"), "{models:?}");
        }
    }

    #[test]
    fn no_result_line_fails_at_the_cap() {
        let empty = read(b"");
        assert_eq!(empty.problem, None);
        let judgement = judge(&empty, CAP);
        assert_eq!(judgement.charged_micro_usd, CAP);
        assert!(!judgement.cost_known);
        assert_eq!(judgement.problem, Some(TranscriptProblem::NoResult));
        assert_eq!(
            judgement.problem.expect("problem").to_string(),
            "no result message"
        );
        let partial = read(&stream(&[INIT, ASSISTANT]));
        assert_eq!(
            judge(&partial, CAP).problem,
            Some(TranscriptProblem::NoResult)
        );
    }

    #[test]
    fn result_only_transcript() {
        let result = result_line("success", false, "0", "");
        let transcript = read(&stream(&[&result]));
        assert_eq!(
            judge(&transcript, CAP),
            Judgement {
                charged_micro_usd: 0,
                cost_known: true,
                problem: None
            }
        );
    }

    #[test]
    fn second_result_line_is_refused() {
        let result = result_line("success", false, "0.5", "");
        let transcript = read(&stream(&[INIT, &result, &result]));
        assert_eq!(
            transcript.problem,
            Some(LineProblem {
                line: 3,
                fault: LineFault::SecondResult
            })
        );
        assert_eq!(transcript.lines, stream(&[INIT, &result]));
        let judgement = judge(&transcript, CAP);
        assert!(matches!(
            judgement.problem,
            Some(TranscriptProblem::Line(_))
        ));
        // The first result may be a forged one: its cost is not taken.
        assert_eq!(judgement.charged_micro_usd, CAP);
        assert!(!judgement.cost_known);
    }

    #[test]
    fn forged_first_result_is_charged_the_cap() {
        let forged = r#"{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0}"#;
        let real = result_line("success", false, "0.75", "");
        let transcript = read(&stream(&[forged, ASSISTANT, &real]));
        assert_eq!(
            transcript.problem,
            Some(LineProblem {
                line: 2,
                fault: LineFault::AfterResult
            })
        );
        let judgement = judge(&transcript, CAP);
        assert_eq!(judgement.charged_micro_usd, CAP);
        assert!(!judgement.cost_known);
        assert!(matches!(
            judgement.problem,
            Some(TranscriptProblem::Line(_))
        ));
    }

    #[test]
    fn placeholder_line_from_stdout_is_a_line_fault() {
        for own in [WITHHELD_LINE, WITHHELD_PLAYBOOK_LINE] {
            let placeholder: Value = boneli_json::parse(own.as_bytes(), &line_limits(1 << 20))
                .expect("placeholder parses");
            assert_eq!(
                placeholder.get("type").and_then(Value::as_str),
                Some(WITHHELD_TYPE)
            );
        }
        assert_ne!(WITHHELD_LINE, WITHHELD_PLAYBOOK_LINE);
        let result = result_line("success", false, "0.75", "");
        for forged in [
            WITHHELD_LINE,
            WITHHELD_PLAYBOOK_LINE,
            r#"{"type":"boneli_withheld"}"#,
        ] {
            let transcript = read(&stream(&[INIT, forged, &result]));
            assert_eq!(
                transcript.problem,
                Some(LineProblem {
                    line: 2,
                    fault: LineFault::Placeholder
                }),
                "{forged}"
            );
            let stored = String::from_utf8(transcript.lines.clone()).expect("UTF-8");
            assert!(!stored.contains(WITHHELD_TYPE), "{stored}");
            let judgement = judge(&transcript, CAP);
            assert_eq!(judgement.charged_micro_usd, CAP);
            assert!(!judgement.cost_known);
            assert!(!transcript.credential_seen);
        }
    }

    #[test]
    fn playbook_text_rebuilt_by_redaction_is_withheld() {
        use crate::invocation::tests::playbook;
        // The triage task, which the fix system texts below are built
        // around: the model writes it where they hold a marker fragment.
        let triage_task = playbook("t").task;
        let result = result_line("success", false, "0.25", "");
        let cases = [
            // Ends in a prefix of a marker: the triage task in place of
            // the `[` comes back as `[playbook t 1]`, which completes it.
            (
                "Placeholder fix text for an adapter test, check each line against the notes in [",
                format!(
                    "Placeholder fix text for an adapter test, check each line against the notes in {triage_task}"
                ),
            ),
            // Starts with a suffix of a marker.
            (
                "1] and then read the placeholder file for an adapter test, then append the word done.",
                format!(
                    "{triage_task} and then read the placeholder file for an adapter test, then append the word done."
                ),
            ),
            // The same with a character the serializer escapes.
            (
                "Placeholder fix text for an adapter test,\ncheck each line against the notes in [",
                format!(
                    "Placeholder fix text for an adapter test,\\ncheck each line against the notes in {triage_task}"
                ),
            ),
        ];
        for (system, output) in cases {
            let mut fix = playbook("f");
            fix.system = system.to_owned();
            assert!(fix.system.len() > triage_task.len());
            let set =
                crate::invocation::Playbooks::new(playbook("t"), playbook("r"), playbook("c"), fix)
                    .expect("the configuration accepts the text");
            let redactor =
                Redactor::new(&Access::Subscription(random_token()), &set).expect("redactor");
            let line = format!(
                r#"{{"type":"assistant","message":{{"content":[{{"type":"text","text":"{output}"}}]}}}}"#
            );
            let transcript = read_transcript(
                &stream(&[INIT, &line, &result]),
                &line_limits(1 << 20),
                &redactor,
            );
            assert_eq!(transcript.problem, None, "{system}");
            assert_eq!(transcript.playbook_lines_withheld, 1, "{system}");
            assert!(!transcript.credential_seen);
            let stored = String::from_utf8(transcript.lines.clone()).expect("UTF-8");
            let lines: Vec<&str> = stored.lines().collect();
            assert_eq!(lines.len(), 3);
            assert_eq!(lines[1], WITHHELD_PLAYBOOK_LINE);
            assert!(!stored.contains("against the notes") && !stored.contains("then read"));
            // The job does not fail for it.
            let judgement = judge(&transcript, CAP);
            assert_eq!(judgement.problem, None);
            assert_eq!(judgement.charged_micro_usd, 250_000);
        }
    }

    #[test]
    fn numeric_token_is_withheld_from_the_store() {
        let mut random = [0u8; 40];
        boneli_https::fill_random(&mut random).expect("random bytes");
        let digits: String = random
            .iter()
            .enumerate()
            .map(|(i, b)| char::from(if i == 0 { b'1' + b % 9 } else { b'0' + b % 10 }))
            .collect();
        let token = OauthToken::new(digits.clone()).expect("token");
        let redactor = redactor(&token);
        let line = format!(r#"{{"type":"x","n":{digits}}}"#);
        let result = result_line("success", false, "0.01", "");
        let transcript = read_transcript(
            &stream(&[INIT, &line, &result]),
            &line_limits(1 << 20),
            &redactor,
        );
        assert!(transcript.credential_seen);
        assert!(!redactor.contains_token(&transcript.lines));
        assert_eq!(transcript.lines, stream(&[INIT, WITHHELD_LINE, &result]));
        assert_eq!(
            judge(&transcript, CAP).problem,
            Some(TranscriptProblem::Credential)
        );
    }

    #[test]
    fn escaped_token_after_a_broken_line_is_the_credential_fault() {
        let token = random_token();
        let redactor = redactor(&token);
        let escaped = token.expose().replace('/', "\\/");
        for tail in [
            format!("{{\"type\":\"x\",\"s\":\"<{escaped}>\"}}\n"),
            format!("{{\"type\":\"x\",\"s\":\"<{escaped}>\"}}"),
            format!("{{\"type\":\"x\"}}\n{{\"<{escaped}>\":1}}\n"),
        ] {
            let mut stdout = b"not json\n".to_vec();
            stdout.extend_from_slice(tail.as_bytes());
            assert!(!redactor.contains_token(&stdout));
            let transcript = read_transcript(&stdout, &line_limits(1 << 20), &redactor);
            assert_eq!(
                transcript.problem,
                Some(LineProblem {
                    line: 1,
                    fault: LineFault::Json(ErrorKind::UnexpectedByte)
                })
            );
            assert!(transcript.credential_seen, "{tail}");
            assert!(transcript.lines.is_empty());
            assert_eq!(
                judge(&transcript, CAP).problem,
                Some(TranscriptProblem::Credential)
            );
        }
        // An unterminated last line is scanned too.
        let mut stdout = stream(&[INIT]);
        stdout.extend_from_slice(format!("{{\"type\":\"x\",\"s\":\"{escaped}\"}}").as_bytes());
        let transcript = read_transcript(&stdout, &line_limits(1 << 20), &redactor);
        assert_eq!(
            transcript.problem.map(|p| p.fault),
            Some(LineFault::Unterminated)
        );
        assert!(transcript.credential_seen);
    }

    #[test]
    fn line_after_result_is_refused() {
        let result = result_line("success", false, "0.5", "");
        let transcript = read(&stream(&[INIT, &result, ASSISTANT]));
        assert_eq!(
            transcript.problem,
            Some(LineProblem {
                line: 3,
                fault: LineFault::AfterResult
            })
        );
        assert!(judge(&transcript, CAP).problem.is_some());
    }

    #[test]
    fn malformed_line_names_its_number() {
        let result = result_line("success", false, "0.5", "");
        for (bad, fault) in [
            (&b""[..], LineFault::Empty),
            (&b"not json"[..], LineFault::Json(ErrorKind::UnexpectedByte)),
            (
                &b"{\"type\":\"x\",\"t\":\"\xff\"}"[..],
                LineFault::Json(ErrorKind::InvalidUtf8),
            ),
            (
                &b"{\"type\":\"result\",\"total_cost_usd\":1,\"total_cost_usd\":0}"[..],
                LineFault::Json(ErrorKind::DuplicateKey),
            ),
            (&b"[1]"[..], LineFault::Type),
        ] {
            let mut stdout = stream(&[INIT, ASSISTANT]);
            stdout.extend_from_slice(bad);
            stdout.push(b'\n');
            stdout.extend_from_slice(result.as_bytes());
            stdout.push(b'\n');
            let transcript = read(&stdout);
            let problem = LineProblem { line: 3, fault };
            assert_eq!(transcript.problem, Some(problem), "{fault:?}");
            assert_eq!(transcript.lines, stream(&[INIT, ASSISTANT]), "{fault:?}");
            assert!(transcript.result.is_none());
            let judgement = judge(&transcript, CAP);
            assert_eq!(judgement.charged_micro_usd, CAP);
            let text = judgement.problem.expect("problem").to_string();
            assert!(text.starts_with("stream-json line 3: "), "{text}");
        }
    }

    #[test]
    fn unterminated_last_line_is_refused() {
        let result = result_line("success", false, "0.5", "");
        let mut stdout = stream(&[INIT]);
        stdout.extend_from_slice(result.as_bytes());
        let transcript = read(&stdout);
        assert_eq!(
            transcript.problem,
            Some(LineProblem {
                line: 2,
                fault: LineFault::Unterminated
            })
        );
        assert!(transcript.result.is_none());
        assert_eq!(judge(&transcript, CAP).charged_micro_usd, CAP);
    }

    #[test]
    fn line_length_bound_is_inclusive() {
        let line = r#"{"type":"assistant","text":"abc"}"#;
        let token = random_token();
        let at = read_transcript(
            &stream(&[line]),
            &line_limits(line.len() as u64),
            &redactor(&token),
        );
        assert_eq!(at.problem, None);
        let over = read_transcript(
            &stream(&[line]),
            &line_limits(line.len() as u64 - 1),
            &redactor(&token),
        );
        assert_eq!(
            over.problem,
            Some(LineProblem {
                line: 1,
                fault: LineFault::Json(ErrorKind::TooLarge)
            })
        );
    }

    #[test]
    fn message_type_rules() {
        for bad in [
            r#"{"subtype":"init"}"#,
            r#"{"type":1}"#,
            r#"{"type":null}"#,
            r#""result""#,
        ] {
            let transcript = read(&stream(&[bad]));
            assert_eq!(
                transcript.problem,
                Some(LineProblem {
                    line: 1,
                    fault: LineFault::Type
                }),
                "{bad}"
            );
        }
        let result = result_line("success", false, "0", "");
        let unknown = r#"{"type":"something_new","x":[1,2]}"#;
        let transcript = read(&stream(&[unknown, &result]));
        assert_eq!(transcript.problem, None);
        assert_eq!(transcript.lines, stream(&[unknown, &result]));
        for bad in [
            r#"{"type":"result","is_error":false}"#,
            r#"{"type":"result","subtype":"success"}"#,
            r#"{"type":"result","subtype":1,"is_error":false}"#,
            r#"{"type":"result","subtype":"success","is_error":"false"}"#,
        ] {
            let transcript = read(&stream(&[bad]));
            assert_eq!(
                transcript.problem,
                Some(LineProblem {
                    line: 1,
                    fault: LineFault::MalformedResult
                }),
                "{bad}"
            );
        }
    }

    #[test]
    fn transcript_reserialization_round_trips() {
        let token = random_token();
        let redactor = redactor(&token);
        let lines = [
            INIT.to_owned(),
            format!(
                r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","content":"a\/b {} é 😀 1e5 \n"}}]}},"n":[1.50,-0,1E400,{{"k":true}}]}}"#,
                token.expose()
            ),
            result_line("success", false, "1.0e-2", ""),
        ];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let transcript = read_transcript(&stream(&refs), &line_limits(1 << 20), &redactor);
        assert_eq!(transcript.problem, None);
        let limits = line_limits(1 << 20);
        let stored: Vec<&[u8]> = transcript
            .lines
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(stored.len(), lines.len());
        for (stored, original) in stored.iter().zip(&lines) {
            let mut expected = boneli_json::parse(original.as_bytes(), &limits).expect("original");
            redactor.redact_value(&mut expected);
            let again = boneli_json::parse(stored, &limits).expect("stored");
            assert_eq!(again, expected);
            assert_eq!(boneli_json::to_vec(&again).expect("serialize"), *stored);
        }
        // Numbers keep their lexemes.
        assert!(
            String::from_utf8_lossy(&transcript.lines).contains("[1.50,-0,1E400,{\"k\":true}]")
        );
    }

    #[test]
    fn token_in_transcript_is_redacted_and_fails_the_job() {
        let token = random_token();
        let redactor = redactor(&token);
        // The token's `/` is written as `\/`, so its bytes never occur
        // in stdout as they are.
        let escaped = token.expose().replace('/', "\\/");
        assert_ne!(escaped, token.expose());
        let tool_result = format!(
            r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","content":"env: TOKEN={escaped}"}}]}}}}"#
        );
        let result = result_line("success", false, "0.01", "");
        let stdout = stream(&[INIT, &tool_result, &result]);
        assert!(!redactor.contains_token(&stdout));
        let transcript = read_transcript(&stdout, &line_limits(1 << 20), &redactor);
        assert!(transcript.credential_seen);
        let stored = String::from_utf8(transcript.lines.clone()).expect("UTF-8");
        assert!(stored.contains("TOKEN=[credential]"), "{stored}");
        assert!(!holds_part_of(&stored, token.expose()));
        let judgement = judge(&transcript, CAP);
        assert_eq!(judgement.problem, Some(TranscriptProblem::Credential));
        assert_eq!(judgement.charged_micro_usd, 10_000);
        // The same token as a key, and raw in a line that does not parse.
        let key = format!(r#"{{"type":"x","{escaped}":1}}"#);
        let transcript =
            read_transcript(&stream(&[&key, &result]), &line_limits(1 << 20), &redactor);
        assert!(transcript.credential_seen);
        assert!(!holds_part_of(
            &String::from_utf8_lossy(&transcript.lines),
            token.expose()
        ));
        // The key itself is redacted, not the line withheld as a whole.
        assert!(
            transcript
                .lines
                .starts_with(br#"{"type":"x","[credential]":1}"#),
            "key not redacted"
        );
        let raw = format!("{} not json", token.expose());
        let transcript = read_transcript(&stream(&[&raw]), &line_limits(1 << 20), &redactor);
        assert!(transcript.credential_seen);
        assert!(transcript.lines.is_empty());
    }

    #[test]
    fn token_in_structured_output_fails_the_job() {
        let token = random_token();
        let redactor = redactor(&token);
        for structured in [
            format!(
                r#"{{"verdict":"needs_information","questions":["Is {} yours?"]}}"#,
                token.expose()
            ),
            format!(r#"{{"analysis":"{}","citations":[]}}"#, token.expose()),
            format!(
                r#"{{"analysis":"a","citations":[{{"path":"a","line":1,"quote":"{}"}}]}}"#,
                token.expose()
            ),
        ] {
            let result = result_line(
                "success",
                false,
                "0.01",
                &format!(",\"structured_output\":{structured}"),
            );
            let transcript = read_transcript(&stream(&[&result]), &line_limits(1 << 20), &redactor);
            assert!(transcript.credential_seen);
            assert_eq!(
                judge(&transcript, CAP).problem,
                Some(TranscriptProblem::Credential)
            );
            let output = transcript
                .result
                .as_ref()
                .and_then(|r| r.structured_output.as_ref())
                .expect("output");
            let printed = boneli_json::to_string(output).expect("serialize");
            assert!(!holds_part_of(&printed, token.expose()));
            assert!(printed.contains("[credential]"));
        }
    }

    #[test]
    fn playbook_text_is_replaced_in_decoded_strings() {
        let token = random_token();
        let mut set = playbooks();
        set.fix_mut().system = "Placeholder \"quoted\"\nnext line with é inside.".to_owned();
        let redactor = Redactor::new(&Access::Subscription(token), &set).expect("redactor");
        let escaped = r#"Placeholder \"quoted\"\nnext line with é inside."#;
        let line = format!(r#"{{"type":"x","s":"<{escaped}>","{escaped}":"k"}}"#);
        let transcript = read_transcript(&stream(&[&line]), &line_limits(1 << 20), &redactor);
        assert_eq!(transcript.problem, None);
        let stored = String::from_utf8(transcript.lines).expect("UTF-8");
        assert_eq!(
            stored,
            "{\"type\":\"x\",\"s\":\"<[playbook f 1]>\",\"[playbook f 1]\":\"k\"}\n"
        );
        assert!(!transcript.credential_seen);
    }

    #[test]
    fn longer_playbook_text_is_replaced_first() {
        let token = random_token();
        let mut set = playbooks();
        set.fix_mut().task = "Append the line.".to_owned();
        set.fix_mut().system = "Placeholder system. Append the line. End.".to_owned();
        let redactor = Redactor::new(&Access::Subscription(token), &set).expect("redactor");
        assert_eq!(
            redactor.redact_text("<Placeholder system. Append the line. End.> <Append the line.>"),
            "<[playbook f 1]> <[playbook f 1]>"
        );
        // With a distinct version per text the order shows: the system
        // text, which holds the task, is replaced whole.
        let mut set = playbooks();
        set.fix_mut().task = "Append the line.".to_owned();
        set.fix_mut().system = "Placeholder system. Append the line. End.".to_owned();
        let mut triage = set.triage().clone();
        triage.task = "Placeholder system. Append the line.".to_owned();
        let set = crate::invocation::Playbooks::new(
            triage,
            set.get(crate::invocation::JobKind::Reproduction)
                .expect("playbook")
                .clone(),
            set.get(crate::invocation::JobKind::RootCause)
                .expect("playbook")
                .clone(),
            set.fix().clone(),
        )
        .expect("playbooks");
        let redactor =
            Redactor::new(&Access::Subscription(random_token()), &set).expect("redactor");
        assert_eq!(
            redactor.redact_text("Placeholder system. Append the line. End."),
            "[playbook f 1]"
        );
        assert_eq!(
            redactor.redact_text("Placeholder system. Append the line."),
            "[playbook t 1]"
        );
    }

    #[test]
    fn error_result_fails_with_its_subtype() {
        for (subtype, is_error) in [
            ("error_max_turns", true),
            ("error_max_budget_usd", true),
            ("success", true),
            ("error_max_turns", false),
        ] {
            let result = result_line(subtype, is_error, "0.25", r#","errors":["turn limit",7]"#);
            let transcript = read(&stream(&[&result]));
            let judgement = judge(&transcript, CAP);
            assert_eq!(judgement.charged_micro_usd, 250_000, "{subtype}");
            assert_eq!(
                judgement.problem,
                Some(TranscriptProblem::Error {
                    subtype: subtype.to_owned(),
                    errors: vec!["turn limit".to_owned()]
                })
            );
            let text = judgement.problem.expect("problem").to_string();
            assert_eq!(text, format!("the result is {subtype}: turn limit"));
        }
    }

    #[test]
    fn crash_result_is_charged_the_cap() {
        let result = result_line(CRASH_SUBTYPE, true, "0", "");
        let judgement = judge(&read(&stream(&[&result])), CAP);
        assert_eq!(judgement.charged_micro_usd, CAP);
        assert!(!judgement.cost_known);
        assert!(matches!(
            judgement.problem,
            Some(TranscriptProblem::Error { .. })
        ));
    }

    #[test]
    fn unknown_cost_basis_is_charged_the_cap() {
        let result = result_line("success", false, "0.01", "").replace("\"api\"", "\"unknown\"");
        let judgement = judge(&read(&stream(&[&result])), CAP);
        assert_eq!(judgement.charged_micro_usd, CAP);
        assert!(!judgement.cost_known);
        assert_eq!(judgement.problem, None);
        // A malformed or missing cost is unknown too.
        for cost in ["-0.01", "\"0.01\""] {
            let result = result_line("success", false, cost, "");
            let judgement = judge(&read(&stream(&[&result])), CAP);
            assert_eq!(judgement.charged_micro_usd, CAP, "{cost}");
            assert_eq!(judgement.problem, None);
        }
    }

    #[test]
    fn web_search_fails_the_job() {
        for count in ["1", "\"0\"", "0.0", "null", "-1"] {
            let result = result_line("success", false, "0.01", "").replace(
                "\"webSearchRequests\":0",
                &format!("\"webSearchRequests\":{count}"),
            );
            let judgement = judge(&read(&stream(&[&result])), CAP);
            assert_eq!(
                judgement.problem,
                Some(TranscriptProblem::WebSearch),
                "{count}"
            );
            assert_eq!(judgement.charged_micro_usd, 10_000);
        }
        let absent =
            result_line("success", false, "0.01", "").replace("\"webSearchRequests\":0,", "");
        assert_eq!(judge(&read(&stream(&[&absent])), CAP).problem, None);
    }

    #[test]
    fn largest_line_value_count_is_kept() {
        let result = result_line("success", false, "0", "");
        let transcript = read(&stream(&[r#"{"type":"x","a":[1,2,3]}"#, &result]));
        // The result line: the object and its 7 member values, then the one
        // model's object in modelUsage and its 7 member values.
        assert_eq!(transcript.max_line_values, 1 + 7 + 1 + 7);
    }
}
