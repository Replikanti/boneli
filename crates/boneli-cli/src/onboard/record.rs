//! The record `boneli onboard` stores after each finished build (ADR-112,
//! D4): JSON of `format` 1 in the evidence store of the build log's root,
//! rendered and parsed with `boneli-json`.
//!
//! The record is the operator's report of a build: its outcome with every
//! field, the adopted configuration's reference and origin, the pass
//! counts, the agent's code checks, what the build could not clean up and
//! what the sweep after it left. It holds agent text (a question, a
//! failure's detail, a declared command), which never goes to standard
//! output or the log; `docs/cli.md` says how to read it. It decides
//! nothing: a later run takes a configuration only from the replayed
//! build log (`boneli_app::ready_config`), since a blob in the evidence
//! store, addressed by hash alone, cannot show that the runner wrote it.
//!
//! The parser is strict: an unknown or a missing key, a `format` other
//! than 1, a value of another type and bytes after the object are
//! refused.

use std::fmt;

use boneli_app::{AgentCheck, CheckCommand, ImageOrigin, RelativePath};
use boneli_domain::{
    Budget, BudgetDimension, BuildBudget, BuildId, BuildOutcome, CheckVerdict, CodeCheck,
    EvidenceRef, Overrun, ProbeRule, Usage,
};
use boneli_json::{Limits, Object, Value};

/// The one format this program writes and reads.
pub const FORMAT: u64 = 1;

/// The largest record read back: 16 MiB. A record's one large text is a
/// question or a failure's detail, which the build keeps up to
/// `boneli_app::MAX_DETAIL_BYTES` (1 MiB); a JSON escape takes at most 6
/// bytes per byte (`\u00XX`), so 6 MiB, and the rest of a record (16
/// suites, two checks with their arguments and paths, the cleanup lines) is
/// far below the 10 MiB left. A smaller bound could refuse a record this
/// program wrote; a larger one only lets a damaged blob cost more to read.
pub const MAX_RECORD_BYTES: usize = 16 << 20;

/// The deepest record: the object, `outcome`, its `checks`, one check and
/// its verdict, five levels; eight leaves room and refuses anything
/// deeper than a record has.
const MAX_RECORD_DEPTH: usize = 8;

/// The most values a record may hold: a check's `run` and `config_paths`
/// are the replica format's arrays, bounded there far below this; 1,000,000
/// is a bound on the reading's work, not on any record this program writes.
const MAX_RECORD_VALUES: usize = 1_000_000;

/// What `boneli onboard` stores after a finished build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The build.
    pub build: BuildId,
    /// How it ended, every field kept.
    pub outcome: BuildOutcome,
    /// The configuration of a `Ready` build: its reference in the evidence
    /// store and its origin; `None` for every other outcome.
    pub config: Option<(EvidenceRef, ImageOrigin)>,
    /// Each suite's lowest and highest pass count of a `Ready` build.
    pub passed: Vec<(String, u64, u64)>,
    /// The code checks an agent declared, with their commands and verdicts.
    pub checks: Vec<AgentCheck>,
    /// What the build reported it could not clean up (`Onboarded::cleanup`).
    pub cleanup: Vec<String>,
    /// What the sweep found the builder had never tried to end (each was
    /// ended then, or is in `left`).
    pub left_open: Vec<String>,
    /// What stays after its second try: a handle the sweep could not end,
    /// the binary's layer, the git directory.
    pub left: Vec<String>,
    /// The environment job's egress log; `None` for an operator's build
    /// and when the log could not be kept.
    pub environment_egress: Option<EvidenceRef>,
    /// The build's limits.
    pub budget: BuildBudget,
}

/// Why a record was refused. Names the key, never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordError(String);

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the record: {}", self.0)
    }
}

impl std::error::Error for RecordError {}

fn refused(why: impl Into<String>) -> RecordError {
    RecordError(why.into())
}

fn origin_name(origin: ImageOrigin) -> &'static str {
    match origin {
        ImageOrigin::Agent => "agent",
        ImageOrigin::Operator => "operator",
    }
}

fn check_name(check: CodeCheck) -> &'static str {
    match check {
        CodeCheck::Lint => "lint",
        CodeCheck::Typecheck => "typecheck",
    }
}

fn rule_name(rule: ProbeRule) -> &'static str {
    match rule {
        ProbeRule::Probed => "probed",
        ProbeRule::FindsItsPlant => "finds_its_plant",
        ProbeRule::CleanWithoutIt => "clean_without_it",
    }
}

fn texts<'a>(items: impl IntoIterator<Item = &'a str>) -> Value {
    Value::Array(items.into_iter().map(Value::from).collect())
}

fn usage(cost_micro_usd: u64, duration_ms: u64) -> Value {
    let mut o = Object::new();
    o.insert("cost_micro_usd", cost_micro_usd);
    o.insert("duration_ms", duration_ms);
    Value::Object(o)
}

fn passed_json(passed: &[(String, u64, u64)]) -> Value {
    Value::Array(
        passed
            .iter()
            .map(|(suite, lowest, highest)| {
                let mut o = Object::new();
                o.insert("suite", suite.as_str());
                o.insert("lowest", *lowest);
                o.insert("highest", *highest);
                Value::Object(o)
            })
            .collect(),
    )
}

fn verdict_json(verdict: &CheckVerdict) -> Value {
    let mut o = Object::new();
    match verdict {
        CheckVerdict::Kept => {
            o.insert("kind", "kept");
        }
        CheckVerdict::NotConfigured { rule, detail } => {
            o.insert("kind", "not_configured");
            o.insert("rule", rule_name(*rule));
            o.insert("detail", detail.as_str());
        }
    }
    Value::Object(o)
}

fn outcome_json(outcome: &BuildOutcome) -> Value {
    let mut o = Object::new();
    o.insert("kind", boneli_app::outcome_kind(outcome));
    match outcome {
        BuildOutcome::Ready {
            config,
            agent,
            passed,
            checks,
        } => {
            o.insert("config", config.as_str());
            o.insert("agent", *agent);
            o.insert("passed", passed_json(passed));
            o.insert(
                "checks",
                Value::Array(
                    checks
                        .iter()
                        .map(|(check, verdict)| {
                            let mut c = Object::new();
                            c.insert("check", check_name(*check));
                            c.insert("verdict", verdict_json(verdict));
                            Value::Object(c)
                        })
                        .collect(),
                ),
            );
        }
        BuildOutcome::Question { text } => {
            o.insert("text", text.as_str());
        }
        BuildOutcome::Exhausted { attempts } => {
            o.insert("attempts", u64::from(*attempts));
        }
        BuildOutcome::Failed { detail } => {
            o.insert("detail", detail.as_str());
        }
        BuildOutcome::OverBudget(overrun) => {
            o.insert(
                "dimension",
                match overrun.dimension {
                    BudgetDimension::Cost => "cost",
                    BudgetDimension::Duration => "duration",
                },
            );
            o.insert(
                "spent",
                usage(overrun.spent.cost_micro_usd, overrun.spent.duration_ms),
            );
            o.insert(
                "budget",
                usage(overrun.budget.cost_micro_usd, overrun.budget.duration_ms),
            );
        }
    }
    Value::Object(o)
}

impl Record {
    /// The record as one JSON object.
    pub fn to_json(&self) -> Value {
        let mut out = Object::new();
        out.insert("format", FORMAT);
        out.insert("build", self.build.as_str());
        out.insert("outcome", outcome_json(&self.outcome));
        out.insert(
            "config",
            self.config.as_ref().map_or(Value::Null, |(r, origin)| {
                let mut o = Object::new();
                o.insert("ref", r.as_str());
                o.insert("origin", origin_name(*origin));
                Value::Object(o)
            }),
        );
        out.insert("passed", passed_json(&self.passed));
        out.insert(
            "checks",
            Value::Array(
                self.checks
                    .iter()
                    .map(|c| {
                        let mut o = Object::new();
                        o.insert("check", check_name(c.command.check));
                        o.insert("after_setup", c.command.after_setup);
                        o.insert("run", texts(c.command.run.iter().map(String::as_str)));
                        o.insert(
                            "config_paths",
                            texts(c.command.config_paths.iter().map(RelativePath::as_str)),
                        );
                        o.insert("verdict", verdict_json(&c.verdict));
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        out.insert("cleanup", texts(self.cleanup.iter().map(String::as_str)));
        out.insert(
            "left_open",
            texts(self.left_open.iter().map(String::as_str)),
        );
        out.insert("left", texts(self.left.iter().map(String::as_str)));
        out.insert(
            "environment_egress",
            self.environment_egress
                .as_ref()
                .map_or(Value::Null, |r| r.as_str().into()),
        );
        let mut budget = Object::new();
        budget.insert("attempts", u64::from(self.budget.attempts));
        budget.insert("cost_micro_usd", self.budget.budget.cost_micro_usd);
        budget.insert("duration_ms", self.budget.budget.duration_ms);
        out.insert("budget", Value::Object(budget));
        Value::Object(out)
    }

    /// The record's bytes.
    pub fn render(&self) -> Result<Vec<u8>, String> {
        boneli_json::to_vec(&self.to_json()).map_err(|e| e.to_string())
    }

    /// Reads a record this program wrote, strictly.
    pub fn parse(bytes: &[u8]) -> Result<Record, RecordError> {
        let limits = Limits::new(MAX_RECORD_BYTES, MAX_RECORD_DEPTH, MAX_RECORD_VALUES)
            .map_err(|e| refused(format!("the bounds: {e}")))?;
        let value =
            boneli_json::parse(bytes, &limits).map_err(|e| refused(format!("not JSON: {e}")))?;
        let mut top = Fields::of(value, "the record")?;
        if top.number("format")? != FORMAT {
            return Err(refused(format!("format is not {FORMAT}")));
        }
        let build = BuildId::new(top.text("build")?).map_err(|_| refused("build is blank"))?;
        let outcome = parse_outcome(top.take("outcome")?)?;
        let config = match top.take("config")? {
            Value::Null => None,
            value => {
                let mut c = Fields::of(value, "config")?;
                let reference = reference(c.text("ref")?, "config.ref")?;
                let origin = match c.text("origin")?.as_str() {
                    "agent" => ImageOrigin::Agent,
                    "operator" => ImageOrigin::Operator,
                    _ => return Err(refused("config.origin is neither agent nor operator")),
                };
                c.done()?;
                Some((reference, origin))
            }
        };
        let passed = parse_passed(top.take("passed")?, "passed")?;
        let checks = array(top.take("checks")?, "checks")?
            .into_iter()
            .map(parse_check)
            .collect::<Result<Vec<_>, _>>()?;
        let cleanup = text_array(top.take("cleanup")?, "cleanup")?;
        let left_open = text_array(top.take("left_open")?, "left_open")?;
        let left = text_array(top.take("left")?, "left")?;
        let environment_egress = match top.take("environment_egress")? {
            Value::Null => None,
            Value::String(r) => Some(reference(r, "environment_egress")?),
            _ => return Err(refused("environment_egress is neither a text nor null")),
        };
        let mut b = Fields::of(top.take("budget")?, "budget")?;
        let attempts = u32::try_from(b.number("attempts")?)
            .map_err(|_| refused("budget.attempts is over 32 bits"))?;
        let budget = BuildBudget {
            attempts,
            budget: Budget {
                cost_micro_usd: b.number("cost_micro_usd")?,
                duration_ms: b.number("duration_ms")?,
            },
        };
        b.done()?;
        top.done()?;
        Ok(Record {
            build,
            outcome,
            config,
            passed,
            checks,
            cleanup,
            left_open,
            left,
            environment_egress,
            budget,
        })
    }
}

/// The members of one object, each taken once; what is left at
/// [`Fields::done`] is an unknown key.
struct Fields {
    at: &'static str,
    object: Object,
}

impl Fields {
    fn of(value: Value, at: &'static str) -> Result<Fields, RecordError> {
        match value {
            Value::Object(object) => Ok(Fields { at, object }),
            _ => Err(refused(format!("{at} is not an object"))),
        }
    }

    fn take(&mut self, key: &str) -> Result<Value, RecordError> {
        self.object
            .remove(key)
            .ok_or_else(|| refused(format!("{} has no {key}", self.at)))
    }

    fn text(&mut self, key: &str) -> Result<String, RecordError> {
        match self.take(key)? {
            Value::String(text) => Ok(text),
            _ => Err(refused(format!("{}.{key} is not a text", self.at))),
        }
    }

    fn number(&mut self, key: &str) -> Result<u64, RecordError> {
        let value = self.take(key)?;
        value
            .as_number()
            .and_then(boneli_json::Number::as_u64)
            .ok_or_else(|| refused(format!("{}.{key} is no unsigned integer", self.at)))
    }

    fn flag(&mut self, key: &str) -> Result<bool, RecordError> {
        self.take(key)?
            .as_bool()
            .ok_or_else(|| refused(format!("{}.{key} is not true or false", self.at)))
    }

    fn done(self) -> Result<(), RecordError> {
        match self.object.keys().next() {
            None => Ok(()),
            Some(_) => Err(refused(format!(
                "{} has a key this format does not",
                self.at
            ))),
        }
    }
}

fn reference(text: String, at: &str) -> Result<EvidenceRef, RecordError> {
    EvidenceRef::parse(&text).map_err(|_| refused(format!("{at} is blank")))
}

fn array(value: Value, at: &str) -> Result<Vec<Value>, RecordError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(refused(format!("{at} is not an array"))),
    }
}

fn text_array(value: Value, at: &str) -> Result<Vec<String>, RecordError> {
    array(value, at)?
        .into_iter()
        .map(|item| match item {
            Value::String(text) => Ok(text),
            _ => Err(refused(format!("{at} holds a value that is not a text"))),
        })
        .collect()
}

fn parse_passed(value: Value, at: &str) -> Result<Vec<(String, u64, u64)>, RecordError> {
    array(value, at)?
        .into_iter()
        .map(|item| {
            let mut p = Fields::of(item, "a pass count")?;
            let suite = p.text("suite")?;
            let lowest = p.number("lowest")?;
            let highest = p.number("highest")?;
            p.done()?;
            Ok((suite, lowest, highest))
        })
        .collect()
}

fn parse_check_name(text: &str) -> Result<CodeCheck, RecordError> {
    match text {
        "lint" => Ok(CodeCheck::Lint),
        "typecheck" => Ok(CodeCheck::Typecheck),
        _ => Err(refused("a check is neither lint nor typecheck")),
    }
}

fn parse_verdict(value: Value) -> Result<CheckVerdict, RecordError> {
    let mut v = Fields::of(value, "a verdict")?;
    let verdict = match v.text("kind")?.as_str() {
        "kept" => CheckVerdict::Kept,
        "not_configured" => {
            let rule = match v.text("rule")?.as_str() {
                "probed" => ProbeRule::Probed,
                "finds_its_plant" => ProbeRule::FindsItsPlant,
                "clean_without_it" => ProbeRule::CleanWithoutIt,
                _ => return Err(refused("a verdict's rule is not one of J8 to J10")),
            };
            CheckVerdict::NotConfigured {
                rule,
                detail: v.text("detail")?,
            }
        }
        _ => return Err(refused("a verdict is neither kept nor not_configured")),
    };
    v.done()?;
    Ok(verdict)
}

fn parse_check(value: Value) -> Result<AgentCheck, RecordError> {
    let mut c = Fields::of(value, "a check")?;
    let check = parse_check_name(&c.text("check")?)?;
    let after_setup = c.flag("after_setup")?;
    let run = text_array(c.take("run")?, "a check's run")?;
    let config_paths = text_array(c.take("config_paths")?, "a check's config_paths")?
        .iter()
        .map(|p| RelativePath::parse(p).map_err(|_| refused("a check's config path")))
        .collect::<Result<Vec<_>, _>>()?;
    let verdict = parse_verdict(c.take("verdict")?)?;
    c.done()?;
    Ok(AgentCheck {
        command: CheckCommand {
            check,
            after_setup,
            run,
            config_paths,
        },
        verdict,
    })
}

fn parse_usage(value: Value, at: &'static str) -> Result<(u64, u64), RecordError> {
    let mut u = Fields::of(value, at)?;
    let cost = u.number("cost_micro_usd")?;
    let duration = u.number("duration_ms")?;
    u.done()?;
    Ok((cost, duration))
}

fn parse_outcome(value: Value) -> Result<BuildOutcome, RecordError> {
    let mut o = Fields::of(value, "outcome")?;
    let outcome = match o.text("kind")?.as_str() {
        "ready" => {
            let config = reference(o.text("config")?, "outcome.config")?;
            let agent = o.flag("agent")?;
            let passed = parse_passed(o.take("passed")?, "outcome.passed")?;
            let checks = array(o.take("checks")?, "outcome.checks")?
                .into_iter()
                .map(|item| {
                    let mut c = Fields::of(item, "an outcome check")?;
                    let check = parse_check_name(&c.text("check")?)?;
                    let verdict = parse_verdict(c.take("verdict")?)?;
                    c.done()?;
                    Ok((check, verdict))
                })
                .collect::<Result<Vec<_>, RecordError>>()?;
            BuildOutcome::Ready {
                config,
                agent,
                passed,
                checks,
            }
        }
        "question" => BuildOutcome::Question {
            text: o.text("text")?,
        },
        "exhausted" => BuildOutcome::Exhausted {
            attempts: u32::try_from(o.number("attempts")?)
                .map_err(|_| refused("outcome.attempts is over 32 bits"))?,
        },
        "failed" => BuildOutcome::Failed {
            detail: o.text("detail")?,
        },
        "over_budget" => {
            let dimension = match o.text("dimension")?.as_str() {
                "cost" => BudgetDimension::Cost,
                "duration" => BudgetDimension::Duration,
                _ => return Err(refused("outcome.dimension is neither cost nor duration")),
            };
            let (spent_cost, spent_duration) = parse_usage(o.take("spent")?, "outcome.spent")?;
            let (cost, duration) = parse_usage(o.take("budget")?, "outcome.budget")?;
            BuildOutcome::OverBudget(Overrun {
                dimension,
                spent: Usage {
                    cost_micro_usd: spent_cost,
                    duration_ms: spent_duration,
                },
                budget: Budget {
                    cost_micro_usd: cost,
                    duration_ms: duration,
                },
            })
        }
        _ => return Err(refused("outcome.kind is no outcome this format has")),
    };
    o.done()?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(text: &str) -> EvidenceRef {
        EvidenceRef::parse(text).expect("a reference")
    }

    fn budget() -> BuildBudget {
        BuildBudget {
            attempts: 3,
            budget: Budget {
                cost_micro_usd: 6_000_000,
                duration_ms: 5_400_000,
            },
        }
    }

    fn agent_check(verdict: CheckVerdict) -> AgentCheck {
        AgentCheck {
            command: CheckCommand {
                check: CodeCheck::Lint,
                after_setup: true,
                run: vec!["npx".into(), "biome".into(), "lint \"x\"\n".into()],
                config_paths: vec![RelativePath::parse("biome.json").expect("a path")],
            },
            verdict,
        }
    }

    fn record(outcome: BuildOutcome) -> Record {
        let ready = matches!(outcome, BuildOutcome::Ready { .. });
        Record {
            build: BuildId::new("run-0123".into()).expect("an id"),
            config: ready.then(|| (reference("sha256:aa"), ImageOrigin::Agent)),
            passed: if ready {
                vec![("unit".into(), 41, 42)]
            } else {
                vec![]
            },
            checks: vec![
                agent_check(CheckVerdict::Kept),
                agent_check(CheckVerdict::NotConfigured {
                    rule: ProbeRule::CleanWithoutIt,
                    detail: "clean \u{2028} on its plant".into(),
                }),
            ],
            cleanup: vec!["pod p-1 did not close".into()],
            left_open: vec!["pod p-2".into()],
            left: vec!["ending the pod p-2: busy".into()],
            environment_egress: Some(reference("sha256:bb")),
            budget: budget(),
            outcome,
        }
    }

    fn every_outcome() -> Vec<BuildOutcome> {
        vec![
            BuildOutcome::Ready {
                config: reference("sha256:aa"),
                agent: true,
                passed: vec![("unit".into(), 41, 42), ("e2e".into(), 3, 3)],
                checks: vec![
                    (CodeCheck::Lint, CheckVerdict::Kept),
                    (
                        CodeCheck::Typecheck,
                        CheckVerdict::NotConfigured {
                            rule: ProbeRule::FindsItsPlant,
                            detail: "no finding".into(),
                        },
                    ),
                ],
            },
            BuildOutcome::Question {
                text: "which \"database\"?\\\n\u{202e}\u{1b}[2J\u{200b}".into(),
            },
            BuildOutcome::Exhausted { attempts: 3 },
            BuildOutcome::Failed {
                detail: "the replica: exit 1".into(),
            },
            BuildOutcome::OverBudget(Overrun {
                dimension: BudgetDimension::Cost,
                spent: Usage {
                    cost_micro_usd: 6_000_001,
                    duration_ms: 10,
                },
                budget: budget().budget,
            }),
            BuildOutcome::OverBudget(Overrun {
                dimension: BudgetDimension::Duration,
                spent: Usage {
                    cost_micro_usd: 1,
                    duration_ms: 5_400_001,
                },
                budget: budget().budget,
            }),
        ]
    }

    #[test]
    fn record_round_trips_every_outcome() {
        for outcome in every_outcome() {
            let record = record(outcome);
            let bytes = record.render().expect("renders");
            assert_eq!(Record::parse(&bytes).expect("parses"), record);
        }
        let mut operator = record(every_outcome().remove(0));
        operator.config = Some((reference("sha256:cc"), ImageOrigin::Operator));
        operator.environment_egress = None;
        operator.left = vec!["layer l-1 was not released".into()];
        assert_eq!(
            Record::parse(&operator.render().expect("renders")).expect("parses"),
            operator
        );
    }

    #[test]
    fn record_keeps_u64_max_counts() {
        let mut record = record(BuildOutcome::OverBudget(Overrun {
            dimension: BudgetDimension::Duration,
            spent: Usage {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
            budget: Budget {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
        }));
        record.passed = vec![("unit".into(), u64::MAX, u64::MAX)];
        record.budget.attempts = u32::MAX;
        record.budget.budget.cost_micro_usd = u64::MAX;
        assert_eq!(
            Record::parse(&record.render().expect("renders")).expect("parses"),
            record
        );
    }

    fn edited(edit: impl FnOnce(&mut Object)) -> Vec<u8> {
        let Value::Object(mut o) = record(every_outcome().remove(0)).to_json() else {
            unreachable!()
        };
        edit(&mut o);
        boneli_json::to_vec(&Value::Object(o)).expect("JSON")
    }

    #[test]
    fn record_parse_is_strict() {
        let refused: Vec<(&str, Vec<u8>)> = vec![
            (
                "unknown key",
                edited(|o| {
                    o.insert("extra", true);
                }),
            ),
            (
                "missing key",
                edited(|o| {
                    o.remove("left");
                }),
            ),
            (
                "format 2",
                edited(|o| {
                    o.insert("format", 2u64);
                }),
            ),
            (
                "format as text",
                edited(|o| {
                    o.insert("format", "1");
                }),
            ),
            (
                "negative count",
                edited(|o| {
                    o.insert(
                        "passed",
                        Value::Array(vec![{
                            let mut p = Object::new();
                            p.insert("suite", "unit");
                            p.insert("lowest", -1i64);
                            p.insert("highest", 1u64);
                            Value::Object(p)
                        }]),
                    );
                }),
            ),
            (
                "attempts over u32",
                edited(|o| {
                    let mut b = Object::new();
                    b.insert("attempts", u64::from(u32::MAX) + 1);
                    b.insert("cost_micro_usd", 1u64);
                    b.insert("duration_ms", 1u64);
                    o.insert("budget", Value::Object(b));
                }),
            ),
            (
                "unknown outcome",
                edited(|o| {
                    let mut k = Object::new();
                    k.insert("kind", "pending");
                    o.insert("outcome", Value::Object(k));
                }),
            ),
            (
                "unknown origin",
                edited(|o| {
                    let mut c = Object::new();
                    c.insert("ref", "sha256:aa");
                    c.insert("origin", "model");
                    o.insert("config", Value::Object(c));
                }),
            ),
            (
                "blank build",
                edited(|o| {
                    o.insert("build", "");
                }),
            ),
            (
                "absolute config path",
                edited(|o| {
                    let Some(Value::Array(checks)) = o.get_mut("checks") else {
                        unreachable!()
                    };
                    let Value::Object(c) = &mut checks[0] else {
                        unreachable!()
                    };
                    c.insert("config_paths", Value::Array(vec!["/etc/passwd".into()]));
                }),
            ),
            (
                "unknown key in a verdict",
                edited(|o| {
                    let Some(Value::Array(checks)) = o.get_mut("checks") else {
                        unreachable!()
                    };
                    let Value::Object(c) = &mut checks[0] else {
                        unreachable!()
                    };
                    let mut v = Object::new();
                    v.insert("kind", "kept");
                    v.insert("detail", "x");
                    c.insert("verdict", Value::Object(v));
                }),
            ),
        ];
        for (name, bytes) in refused {
            assert!(Record::parse(&bytes).is_err(), "{name} was read");
        }
        let mut trailing = record(every_outcome().remove(0)).render().expect("renders");
        trailing.extend_from_slice(b" {}");
        assert!(
            Record::parse(&trailing).is_err(),
            "trailing bytes were read"
        );
        let mut duplicate = record(every_outcome().remove(0)).render().expect("renders");
        duplicate.pop();
        duplicate.extend_from_slice(b",\"left\":[]}");
        assert!(
            Record::parse(&duplicate).is_err(),
            "a duplicate key was read"
        );
        // The error names the key, never a value.
        let error = Record::parse(&edited(|o| {
            o.insert("build", 7u64);
        }))
        .expect_err("refused")
        .to_string();
        assert!(error.contains("build"), "{error}");
    }
}
