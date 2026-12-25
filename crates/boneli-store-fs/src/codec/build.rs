//! The build log format, version 5 (ADR-072, D10; ADR-080, D8; ADR-096, D8; ADR-105): one
//! JSON object per line under the run log's rules (ADR-012, D3; the parent module), with a
//! header of its own so that neither kind of log reads as the other.
//!
//! Line 1 is the header,
//! `{"format":"boneli-build-log","version":5,"build":s,"limits":{"attempts":n,"budget":{"cost_micro_usd":n,"duration_ms":n}}}`;
//! every further line is one event, `{"event":"<BuildEvent variant>", ...}`
//! with the variant's fields in declaration order and named as in
//! `boneli_domain`. As in the run log, enums without data are their
//! variant names, numbers `u64` lexemes (`attempts` and a confirmation's
//! `run` a `u32`'s), and enums with data objects,
//! `{"kind":"<variant>", ...}`, whose payload enum without data is named
//! for its type (`case`). An `Option` is its value or `null`. A pair of a
//! name and a count is an object with both named:
//! `{"suite":s,"runner":s}` for a suite plan, `{"suite":s,"passed":n}` for a
//! suite's passed cases, `{"host":s,"connections":n}` for an egress host,
//! `{"case":s,"outcome":s}` for a planted case as a report gave it. A
//! probe's exit status is `{"kind":"Code","code":n}`, `{"kind":"Signal",
//! "signal":n}` or `{"kind":"TimedOut"}`, its numbers the domain's `i32`s
//! (signed lexemes). A planted pod is `{"kind":"PassFail"}`,
//! `{"kind":"Unhandled"}` or `{"kind":"Guard","arm":s}`. Version 1, without
//! `ChecksProbed`, version 2, without the planted run `FileFailedAlone`,
//! version 3, without the guard pod, and version 4, without the guard's
//! words, are refused. The guard's words of a planted run (ADR-105, D8)
//! are `{"case":s,"code":n}` for a code the guard's sentence gives, and
//! `{"kind":"GuardStopped","line":s}` for a run whose output held one of
//! the guard's lines.
//!
//! The run log's limits hold for every line (D10 derives what fits): the
//! deepest line is a planted case inside a `PlantsFinished` event, event →
//! `observations` → observation → `run` → `cases` → case, depth 6, the
//! run log's own. Decoding is as strict and fails closed the same way: a
//! line must be byte for byte the encoding of what it decodes to, and
//! errors carry no content of the line.

use boneli_app::BuildStart;
use boneli_domain::{
    Budget, BuildBudget, BuildEvent, BuildEventKind, BuildId, BuildSource, CodeCheck,
    CodeCheckOutcome, DeclaredCheck, EgressSummary, ExemptionRecord, ExitStatus, GuardArm,
    GuardLine, PlantCase, PlantObservation, PlantPod, PlantRun, PlantSelection, PlantedOutcome,
    ProbeObservation, ProbePod, ProbeRun, Proposal, SuitePlan, TrialResult, TrialStep,
};
use boneli_json::{Object, Value};

use super::{
    Decoded, Malformed, UNKNOWN_KIND, Unwritable, checked_line, commit_sha, evidence_ref, kind_of,
    member, named, named_value, number, number_u32, object, read_line, string, string_list,
    strings, transcript, transcript_value, usage, usage_value,
};

/// The `format` of the header: not the run log's, so a run log never
/// loads as a build's and a build log never as a run's.
const FORMAT: &str = "boneli-build-log";

/// The one version this store reads and writes: 2 added `ChecksProbed`
/// (ADR-080, D8), 3 the planted run `FileFailedAlone` (ADR-096, D8), 4
/// the guard pod P3 (ADR-105: a pod is an object, `{"kind":"Guard",
/// "arm":s}` among them, four planted cases more and the
/// `PlantsFinished` field `guarded`), 5 the guard's words (ADR-105, D8:
/// `exits` on the planted runs `Ran` and `FileFailedAlone`, and the run
/// `GuardStopped`); a version 1, 2, 3 or 4 log is refused by its version.
const VERSION: u64 = 5;

/// Every trial step, in declaration order.
pub(super) const TRIAL_STEPS: [TrialStep; 6] = [
    TrialStep::Check,
    TrialStep::Prepare,
    TrialStep::Open,
    TrialStep::Integrity,
    TrialStep::Baseline,
    TrialStep::Planted,
];

/// Every planted pod: P1, P2 and P3 under each arm (ADR-105).
#[cfg(test)]
pub(super) const PLANT_PODS: [PlantPod; 7] = [
    PlantPod::PassFail,
    PlantPod::Unhandled,
    PlantPod::Guard(GuardArm::None),
    PlantPod::Guard(GuardArm::Crash),
    PlantPod::Guard(GuardArm::Idle),
    PlantPod::Guard(GuardArm::Late),
    PlantPod::Guard(GuardArm::Restart),
];

/// Every arm of P3, in declaration order.
pub(super) const GUARD_ARMS: [GuardArm; 5] = [
    GuardArm::None,
    GuardArm::Crash,
    GuardArm::Idle,
    GuardArm::Late,
    GuardArm::Restart,
];

/// Every line of the guard a run can end with, in declaration order.
pub(super) const GUARD_LINES: [GuardLine; 2] = GuardLine::ALL;

/// Every outcome of a planted case.
pub(super) const PLANTED_OUTCOMES: [PlantedOutcome; 4] = [
    PlantedOutcome::Passed,
    PlantedOutcome::Failed,
    PlantedOutcome::Errored,
    PlantedOutcome::Skipped,
];

/// Every outcome of a code check, in declaration order.
pub(super) const CHECK_OUTCOMES: [CodeCheckOutcome; 3] = [
    CodeCheckOutcome::Clean,
    CodeCheckOutcome::Findings,
    CodeCheckOutcome::Broken,
];

// ------------------------------------------------------------- Encoding

fn kind_name(kind: BuildEventKind) -> &'static str {
    match kind {
        BuildEventKind::Requested => "Requested",
        BuildEventKind::ProposalWritten => "ProposalWritten",
        BuildEventKind::TrialFinished => "TrialFinished",
        BuildEventKind::ConfirmationFinished => "ConfirmationFinished",
        BuildEventKind::ChecksProbed => "ChecksProbed",
        BuildEventKind::PlantsFinished => "PlantsFinished",
        BuildEventKind::Adopted => "Adopted",
        BuildEventKind::JobFailed => "JobFailed",
    }
}

fn trial_step_name(step: TrialStep) -> &'static str {
    match step {
        TrialStep::Check => "Check",
        TrialStep::Prepare => "Prepare",
        TrialStep::Open => "Open",
        TrialStep::Integrity => "Integrity",
        TrialStep::Baseline => "Baseline",
        TrialStep::Planted => "Planted",
    }
}

fn guard_arm_name(arm: GuardArm) -> &'static str {
    match arm {
        GuardArm::None => "None",
        GuardArm::Crash => "Crash",
        GuardArm::Idle => "Idle",
        GuardArm::Late => "Late",
        GuardArm::Restart => "Restart",
    }
}

fn guard_line_name(line: GuardLine) -> &'static str {
    match line {
        GuardLine::HeldNoFile => "HeldNoFile",
        GuardLine::ForcedExit => "ForcedExit",
    }
}

fn plant_case_name(case: PlantCase) -> &'static str {
    match case {
        PlantCase::Pass => "Pass",
        PlantCase::Fail => "Fail",
        PlantCase::Flaky => "Flaky",
        PlantCase::Snapshot => "Snapshot",
        PlantCase::Unhandled => "Unhandled",
        PlantCase::Todo => "Todo",
        PlantCase::Worker => "Worker",
        PlantCase::Crawler => "Crawler",
        PlantCase::Crash => "Crash",
        PlantCase::Idle => "Idle",
        PlantCase::Late => "Late",
    }
}

fn planted_outcome_name(outcome: PlantedOutcome) -> &'static str {
    match outcome {
        PlantedOutcome::Passed => "Passed",
        PlantedOutcome::Failed => "Failed",
        PlantedOutcome::Errored => "Errored",
        PlantedOutcome::Skipped => "Skipped",
    }
}

/// `[{<name_key>:s,<count_key>:n}, ...]`, in order.
fn counts_value(items: &[(String, u64)], name_key: &str, count_key: &str) -> Value {
    Value::Array(
        items
            .iter()
            .map(|(name, count)| {
                let mut o = Object::with_capacity(2);
                o.insert(name_key, name.as_str());
                o.insert(count_key, *count);
                Value::Object(o)
            })
            .collect(),
    )
}

fn source_value(source: &BuildSource) -> Value {
    let mut o = Object::with_capacity(2);
    match source {
        BuildSource::Agent => {
            o.insert("kind", "Agent");
        }
        BuildSource::Operator { config } => {
            o.insert("kind", "Operator");
            o.insert("config", config.as_str());
        }
    }
    Value::Object(o)
}

fn plan_value(plan: &SuitePlan) -> Value {
    let mut o = Object::with_capacity(2);
    o.insert("suite", plan.suite.as_str());
    o.insert("runner", plan.runner.as_str());
    Value::Object(o)
}

fn proposal_value(proposal: &Proposal) -> Value {
    let mut o = Object::with_capacity(3);
    match proposal {
        Proposal::Config { config, suites } => {
            o.insert("kind", "Config");
            o.insert("config", config.as_str());
            o.insert(
                "suites",
                Value::Array(suites.iter().map(plan_value).collect()),
            );
        }
        Proposal::Question { text } => {
            o.insert("kind", "Question");
            o.insert("text", text.as_str());
        }
    }
    Value::Object(o)
}

fn exemption_value(record: &ExemptionRecord) -> Value {
    let mut o = Object::with_capacity(5);
    o.insert("container", record.container.as_str());
    o.insert("image", record.image.as_str());
    o.insert("digest", record.digest.as_str());
    o.insert("registry", record.registry.as_str());
    o.insert("scope", record.scope.as_str());
    Value::Object(o)
}

fn egress_value(egress: Option<&EgressSummary>) -> Value {
    let Some(egress) = egress else {
        return Value::Null;
    };
    let mut o = Object::with_capacity(4);
    o.insert("log", egress.log.as_str());
    o.insert(
        "connections",
        counts_value(&egress.connections, "host", "connections"),
    );
    o.insert("refused", strings(&egress.refused));
    o.insert("refused_left_out", egress.refused_left_out);
    Value::Object(o)
}

fn trial_result_value(result: &TrialResult) -> Value {
    let mut o = Object::with_capacity(3);
    match result {
        TrialResult::Refused { step, detail } => {
            o.insert("kind", "Refused");
            o.insert("step", trial_step_name(*step));
            o.insert("detail", detail.as_str());
        }
        TrialResult::Green { passed } => {
            o.insert("kind", "Green");
            o.insert("passed", counts_value(passed, "suite", "passed"));
        }
    }
    Value::Object(o)
}

fn pod_value(pod: PlantPod) -> Value {
    let mut o = Object::with_capacity(2);
    match pod {
        PlantPod::PassFail => {
            o.insert("kind", "PassFail");
        }
        PlantPod::Unhandled => {
            o.insert("kind", "Unhandled");
        }
        PlantPod::Guard(arm) => {
            o.insert("kind", "Guard");
            o.insert("arm", guard_arm_name(arm));
        }
    }
    Value::Object(o)
}

fn selection_value(selection: PlantSelection) -> Value {
    let mut o = Object::with_capacity(2);
    match selection {
        PlantSelection::Suite => {
            o.insert("kind", "Suite");
        }
        PlantSelection::Single(case) => {
            o.insert("kind", "Single");
            o.insert("case", plant_case_name(case));
        }
        PlantSelection::File => {
            o.insert("kind", "File");
        }
    }
    Value::Object(o)
}

fn plant_run_value(run: &PlantRun) -> Value {
    let mut o = Object::with_capacity(4);
    match run {
        PlantRun::NoReport => {
            o.insert("kind", "NoReport");
        }
        PlantRun::Refused { detail } => {
            o.insert("kind", "Refused");
            o.insert("detail", detail.as_str());
        }
        PlantRun::GuardStopped { line } => {
            o.insert("kind", "GuardStopped");
            o.insert("line", guard_line_name(*line));
        }
        PlantRun::FileFailedAlone { detail, exits } => {
            o.insert("kind", "FileFailedAlone");
            o.insert("detail", detail.as_str());
            o.insert("exits", exits_value(exits));
        }
        PlantRun::Ran {
            green,
            suites,
            cases,
            unplanted_failures,
            exits,
        } => {
            o.insert("kind", "Ran");
            o.insert("green", *green);
            o.insert("suites", strings(suites));
            o.insert(
                "cases",
                Value::Array(
                    cases
                        .iter()
                        .map(|(case, outcome)| {
                            let mut c = Object::with_capacity(2);
                            c.insert("case", plant_case_name(*case));
                            c.insert("outcome", planted_outcome_name(*outcome));
                            Value::Object(c)
                        })
                        .collect(),
                ),
            );
            o.insert("unplanted_failures", *unplanted_failures);
            o.insert("exits", exits_value(exits));
        }
    }
    Value::Object(o)
}

fn exits_value(exits: &[(PlantCase, u8)]) -> Value {
    Value::Array(
        exits
            .iter()
            .map(|(case, code)| {
                let mut c = Object::with_capacity(2);
                c.insert("case", plant_case_name(*case));
                c.insert("code", u64::from(*code));
                Value::Object(c)
            })
            .collect(),
    )
}

fn observation_value(observation: &PlantObservation) -> Value {
    let mut o = Object::with_capacity(4);
    o.insert("suite", observation.suite.as_str());
    o.insert("pod", pod_value(observation.pod));
    o.insert("selection", selection_value(observation.selection));
    o.insert("run", plant_run_value(&observation.run));
    Value::Object(o)
}

fn code_check_name(check: CodeCheck) -> &'static str {
    match check {
        CodeCheck::Lint => "Lint",
        CodeCheck::Typecheck => "Typecheck",
    }
}

fn probe_pod_name(pod: ProbePod) -> &'static str {
    match pod {
        ProbePod::L => "L",
        ProbePod::T => "T",
    }
}

fn check_outcome_name(outcome: CodeCheckOutcome) -> &'static str {
    match outcome {
        CodeCheckOutcome::Clean => "Clean",
        CodeCheckOutcome::Findings => "Findings",
        CodeCheckOutcome::Broken => "Broken",
    }
}

fn declared_value(declared: &DeclaredCheck) -> Value {
    let mut o = Object::with_capacity(2);
    o.insert("check", code_check_name(declared.check));
    o.insert("after_setup", declared.after_setup);
    Value::Object(o)
}

/// `{"kind":"Code","code":n}`, `{"kind":"Signal","signal":n}` or
/// `{"kind":"TimedOut"}`; the numbers are the `i32`s the domain holds.
fn exit_value(status: ExitStatus) -> Value {
    let mut o = Object::with_capacity(2);
    match status {
        ExitStatus::Code(code) => {
            o.insert("kind", "Code");
            o.insert("code", i64::from(code));
        }
        ExitStatus::Signal(signal) => {
            o.insert("kind", "Signal");
            o.insert("signal", i64::from(signal));
        }
        ExitStatus::TimedOut => {
            o.insert("kind", "TimedOut");
        }
    }
    Value::Object(o)
}

fn probe_run_value(run: &ProbeRun) -> Value {
    let mut o = Object::with_capacity(4);
    match run {
        ProbeRun::Refused { detail } => {
            o.insert("kind", "Refused");
            o.insert("detail", detail.as_str());
        }
        ProbeRun::Ran {
            status,
            outcome,
            tail,
        } => {
            o.insert("kind", "Ran");
            o.insert("status", exit_value(*status));
            o.insert("outcome", check_outcome_name(*outcome));
            o.insert("tail", tail.as_str());
        }
    }
    Value::Object(o)
}

fn probe_observation_value(observation: &ProbeObservation) -> Value {
    let mut o = Object::with_capacity(3);
    o.insert("check", code_check_name(observation.check));
    o.insert("pod", probe_pod_name(observation.pod));
    o.insert("run", probe_run_value(&observation.run));
    Value::Object(o)
}

/// The header of a build's log.
pub(crate) fn encode_header(id: &BuildId, start: &BuildStart) -> Value {
    let mut b = Object::with_capacity(2);
    b.insert("cost_micro_usd", start.limits.budget.cost_micro_usd);
    b.insert("duration_ms", start.limits.budget.duration_ms);
    let mut l = Object::with_capacity(2);
    l.insert("attempts", u64::from(start.limits.attempts));
    l.insert("budget", Value::Object(b));
    let mut o = Object::with_capacity(4);
    o.insert("format", FORMAT);
    o.insert("version", VERSION);
    o.insert("build", id.as_str());
    o.insert("limits", Value::Object(l));
    Value::Object(o)
}

/// One build event. The match is exhaustive, so a new `BuildEvent`
/// variant does not compile until it has an encoding.
pub(crate) fn encode_event(event: &BuildEvent) -> Value {
    let mut o = Object::with_capacity(7);
    o.insert("event", kind_name(event.kind()));
    match event {
        BuildEvent::Requested { commit, source } => {
            o.insert("commit", commit.as_str());
            o.insert("source", source_value(source));
        }
        BuildEvent::ProposalWritten {
            proposal,
            transcript,
            usage,
        } => {
            o.insert("proposal", proposal_value(proposal));
            o.insert("transcript", transcript_value(transcript));
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::TrialFinished {
            exemptions,
            egress,
            result,
            usage,
        } => {
            o.insert(
                "exemptions",
                Value::Array(exemptions.iter().map(exemption_value).collect()),
            );
            o.insert("egress", egress_value(egress.as_ref()));
            o.insert("result", trial_result_value(result));
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::ConfirmationFinished { run, result, usage } => {
            o.insert("run", u64::from(*run));
            o.insert("result", trial_result_value(result));
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::ChecksProbed {
            declared,
            places,
            skipped_l,
            skipped_t,
            observations,
            usage,
        } => {
            o.insert(
                "declared",
                Value::Array(declared.iter().map(declared_value).collect()),
            );
            o.insert("places", strings(places));
            o.insert("skipped_l", strings(skipped_l));
            o.insert("skipped_t", strings(skipped_t));
            o.insert(
                "observations",
                Value::Array(observations.iter().map(probe_observation_value).collect()),
            );
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::PlantsFinished {
            observations,
            guarded,
            usage,
        } => {
            o.insert(
                "observations",
                Value::Array(observations.iter().map(observation_value).collect()),
            );
            o.insert("guarded", strings(guarded));
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::Adopted { config, usage } => {
            o.insert("config", config.as_str());
            o.insert("usage", usage_value(usage));
        }
        BuildEvent::JobFailed { detail, usage } => {
            o.insert("detail", detail.as_str());
            o.insert("usage", usage_value(usage));
        }
    }
    Value::Object(o)
}

// ------------------------------------------------------------- Decoding

/// The array at `key`, each element decoded by `item`.
fn array<T>(o: &Object, key: &'static str, item: fn(&Value) -> Decoded<T>) -> Decoded<Vec<T>> {
    member(o, key)?
        .as_array()
        .ok_or(Malformed::Field(key, "not an array"))?
        .iter()
        .map(item)
        .collect()
}

fn boolean(o: &Object, key: &'static str) -> Decoded<bool> {
    member(o, key)?
        .as_bool()
        .ok_or(Malformed::Field(key, "not a boolean"))
}

fn suite_count(value: &Value) -> Decoded<(String, u64)> {
    let o = object(value, "passed", &["suite", "passed"])?;
    Ok((string(o, "suite")?, number(o, "passed")?))
}

fn host_count(value: &Value) -> Decoded<(String, u64)> {
    let o = object(value, "connections", &["host", "connections"])?;
    Ok((string(o, "host")?, number(o, "connections")?))
}

fn source(value: &Value) -> Decoded<BuildSource> {
    match kind_of(value, "source")? {
        "Agent" => object(value, "source", &["kind"]).map(|_| BuildSource::Agent),
        "Operator" => {
            let o = object(value, "source", &["kind", "config"])?;
            Ok(BuildSource::Operator {
                config: evidence_ref(o, "config")?,
            })
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn plan(value: &Value) -> Decoded<SuitePlan> {
    let o = object(value, "suites", &["suite", "runner"])?;
    Ok(SuitePlan {
        suite: string(o, "suite")?,
        runner: string(o, "runner")?,
    })
}

fn proposal(value: &Value) -> Decoded<Proposal> {
    match kind_of(value, "proposal")? {
        "Config" => {
            let o = object(value, "proposal", &["kind", "config", "suites"])?;
            Ok(Proposal::Config {
                config: evidence_ref(o, "config")?,
                suites: array(o, "suites", plan)?,
            })
        }
        "Question" => {
            let o = object(value, "proposal", &["kind", "text"])?;
            Ok(Proposal::Question {
                text: string(o, "text")?,
            })
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn exemption(value: &Value) -> Decoded<ExemptionRecord> {
    let o = object(
        value,
        "exemptions",
        &["container", "image", "digest", "registry", "scope"],
    )?;
    Ok(ExemptionRecord {
        container: string(o, "container")?,
        image: string(o, "image")?,
        digest: string(o, "digest")?,
        registry: string(o, "registry")?,
        scope: string(o, "scope")?,
    })
}

fn egress(value: &Value) -> Decoded<Option<EgressSummary>> {
    if value.is_null() {
        return Ok(None);
    }
    let o = object(
        value,
        "egress",
        &["log", "connections", "refused", "refused_left_out"],
    )?;
    Ok(Some(EgressSummary {
        log: evidence_ref(o, "log")?,
        connections: array(o, "connections", host_count)?,
        refused: string_list(o, "refused")?,
        refused_left_out: number(o, "refused_left_out")?,
    }))
}

fn trial_result(value: &Value) -> Decoded<TrialResult> {
    match kind_of(value, "result")? {
        "Refused" => {
            let o = object(value, "result", &["kind", "step", "detail"])?;
            Ok(TrialResult::Refused {
                step: named(o, "step", &TRIAL_STEPS, trial_step_name)?,
                detail: string(o, "detail")?,
            })
        }
        "Green" => {
            let o = object(value, "result", &["kind", "passed"])?;
            Ok(TrialResult::Green {
                passed: array(o, "passed", suite_count)?,
            })
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn pod(value: &Value) -> Decoded<PlantPod> {
    let unit = |pod| object(value, "pod", &["kind"]).map(|_| pod);
    match kind_of(value, "pod")? {
        "PassFail" => unit(PlantPod::PassFail),
        "Unhandled" => unit(PlantPod::Unhandled),
        "Guard" => {
            let o = object(value, "pod", &["kind", "arm"])?;
            Ok(PlantPod::Guard(named(
                o,
                "arm",
                &GUARD_ARMS,
                guard_arm_name,
            )?))
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn selection(value: &Value) -> Decoded<PlantSelection> {
    let unit = |selection| object(value, "selection", &["kind"]).map(|_| selection);
    match kind_of(value, "selection")? {
        "Suite" => unit(PlantSelection::Suite),
        "Single" => {
            let o = object(value, "selection", &["kind", "case"])?;
            Ok(PlantSelection::Single(named(
                o,
                "case",
                &PlantCase::ALL,
                plant_case_name,
            )?))
        }
        "File" => unit(PlantSelection::File),
        _ => Err(UNKNOWN_KIND),
    }
}

fn planted(value: &Value) -> Decoded<(PlantCase, PlantedOutcome)> {
    let o = object(value, "cases", &["case", "outcome"])?;
    Ok((
        named(o, "case", &PlantCase::ALL, plant_case_name)?,
        named(o, "outcome", &PLANTED_OUTCOMES, planted_outcome_name)?,
    ))
}

fn exit(value: &Value) -> Decoded<(PlantCase, u8)> {
    let o = object(value, "exits", &["case", "code"])?;
    Ok((
        named(o, "case", &PlantCase::ALL, plant_case_name)?,
        u8::try_from(number(o, "code")?).map_err(|_| Malformed::Field("code", "above u8::MAX"))?,
    ))
}

fn plant_run(value: &Value) -> Decoded<PlantRun> {
    match kind_of(value, "run")? {
        "NoReport" => object(value, "run", &["kind"]).map(|_| PlantRun::NoReport),
        "GuardStopped" => {
            let o = object(value, "run", &["kind", "line"])?;
            Ok(PlantRun::GuardStopped {
                line: named(o, "line", &GUARD_LINES, guard_line_name)?,
            })
        }
        "Refused" => {
            let o = object(value, "run", &["kind", "detail"])?;
            Ok(PlantRun::Refused {
                detail: string(o, "detail")?,
            })
        }
        "FileFailedAlone" => {
            let o = object(value, "run", &["kind", "detail", "exits"])?;
            Ok(PlantRun::FileFailedAlone {
                detail: string(o, "detail")?,
                exits: array(o, "exits", exit)?,
            })
        }
        "Ran" => {
            let o = object(
                value,
                "run",
                &[
                    "kind",
                    "green",
                    "suites",
                    "cases",
                    "unplanted_failures",
                    "exits",
                ],
            )?;
            Ok(PlantRun::Ran {
                green: boolean(o, "green")?,
                suites: string_list(o, "suites")?,
                cases: array(o, "cases", planted)?,
                unplanted_failures: number(o, "unplanted_failures")?,
                exits: array(o, "exits", exit)?,
            })
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn observation(value: &Value) -> Decoded<PlantObservation> {
    let o = object(value, "observations", &["suite", "pod", "selection", "run"])?;
    Ok(PlantObservation {
        suite: string(o, "suite")?,
        pod: pod(member(o, "pod")?)?,
        selection: selection(member(o, "selection")?)?,
        run: plant_run(member(o, "run")?)?,
    })
}

fn declared_check(value: &Value) -> Decoded<DeclaredCheck> {
    let o = object(value, "declared", &["check", "after_setup"])?;
    Ok(DeclaredCheck {
        check: named(o, "check", &CodeCheck::ALL, code_check_name)?,
        after_setup: boolean(o, "after_setup")?,
    })
}

/// An `i32` at `key`: what an exit code or a signal number is in the
/// domain.
fn number_i32(o: &Object, key: &'static str) -> Decoded<i32> {
    member(o, key)?
        .as_number()
        .and_then(|n| n.as_i64())
        .and_then(|n| i32::try_from(n).ok())
        .ok_or(Malformed::Field(key, "not a 32-bit integer"))
}

fn exit_status(value: &Value) -> Decoded<ExitStatus> {
    match kind_of(value, "status")? {
        "Code" => {
            let o = object(value, "status", &["kind", "code"])?;
            Ok(ExitStatus::Code(number_i32(o, "code")?))
        }
        "Signal" => {
            let o = object(value, "status", &["kind", "signal"])?;
            Ok(ExitStatus::Signal(number_i32(o, "signal")?))
        }
        "TimedOut" => object(value, "status", &["kind"]).map(|_| ExitStatus::TimedOut),
        _ => Err(UNKNOWN_KIND),
    }
}

fn probe_run(value: &Value) -> Decoded<ProbeRun> {
    match kind_of(value, "run")? {
        "Refused" => {
            let o = object(value, "run", &["kind", "detail"])?;
            Ok(ProbeRun::Refused {
                detail: string(o, "detail")?,
            })
        }
        "Ran" => {
            let o = object(value, "run", &["kind", "status", "outcome", "tail"])?;
            Ok(ProbeRun::Ran {
                status: exit_status(member(o, "status")?)?,
                outcome: named(o, "outcome", &CHECK_OUTCOMES, check_outcome_name)?,
                tail: string(o, "tail")?,
            })
        }
        _ => Err(UNKNOWN_KIND),
    }
}

fn probe_observation(value: &Value) -> Decoded<ProbeObservation> {
    let o = object(value, "observations", &["check", "pod", "run"])?;
    Ok(ProbeObservation {
        check: named(o, "check", &CodeCheck::ALL, code_check_name)?,
        pod: named(o, "pod", &ProbePod::ALL, probe_pod_name)?,
        run: probe_run(member(o, "run")?)?,
    })
}

/// The header: the build id and how the build started, in version 5.
pub(crate) fn decode_header(value: &Value) -> Decoded<(BuildId, BuildStart)> {
    let o = value
        .as_object()
        .ok_or(Malformed::Line("the header is not an object"))?;
    if o.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(Malformed::Line("not a boneli build log"));
    }
    if o.get("version")
        .and_then(Value::as_number)
        .map(|n| n.as_str())
        != Some("5")
    {
        return Err(Malformed::Line("an unsupported build log version"));
    }
    let o = object(value, "header", &["format", "version", "build", "limits"])?;
    let l = object(member(o, "limits")?, "limits", &["attempts", "budget"])?;
    let b = object(
        member(l, "budget")?,
        "budget",
        &["cost_micro_usd", "duration_ms"],
    )?;
    let id = BuildId::new(string(o, "build")?)
        .map_err(|_| Malformed::Field("build", "a blank build id"))?;
    Ok((
        id,
        BuildStart {
            limits: BuildBudget {
                attempts: number_u32(l, "attempts")?,
                budget: Budget {
                    cost_micro_usd: number(b, "cost_micro_usd")?,
                    duration_ms: number(b, "duration_ms")?,
                },
            },
        },
    ))
}

/// One build event. The match over `BuildEventKind` is exhaustive, so a
/// new event kind does not compile until it decodes.
pub(crate) fn decode_event(value: &Value) -> Decoded<BuildEvent> {
    let o = value
        .as_object()
        .ok_or(Malformed::Line("an event is not an object"))?;
    let name = o
        .get("event")
        .ok_or(Malformed::Missing("event"))?
        .as_str()
        .ok_or(Malformed::Field("event", "not a string"))?;
    let kind = named_value(name, "event", &BuildEventKind::ALL, kind_name)?;
    let event = match kind {
        BuildEventKind::Requested => {
            let o = object(value, "event", &["event", "commit", "source"])?;
            BuildEvent::Requested {
                commit: commit_sha(o, "commit")?,
                source: source(member(o, "source")?)?,
            }
        }
        BuildEventKind::ProposalWritten => {
            let o = object(
                value,
                "event",
                &["event", "proposal", "transcript", "usage"],
            )?;
            BuildEvent::ProposalWritten {
                proposal: proposal(member(o, "proposal")?)?,
                transcript: transcript(o)?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::TrialFinished => {
            let o = object(
                value,
                "event",
                &["event", "exemptions", "egress", "result", "usage"],
            )?;
            BuildEvent::TrialFinished {
                exemptions: array(o, "exemptions", exemption)?,
                egress: egress(member(o, "egress")?)?,
                result: trial_result(member(o, "result")?)?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::ConfirmationFinished => {
            let o = object(value, "event", &["event", "run", "result", "usage"])?;
            BuildEvent::ConfirmationFinished {
                run: number_u32(o, "run")?,
                result: trial_result(member(o, "result")?)?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::ChecksProbed => {
            let o = object(
                value,
                "event",
                &[
                    "event",
                    "declared",
                    "places",
                    "skipped_l",
                    "skipped_t",
                    "observations",
                    "usage",
                ],
            )?;
            BuildEvent::ChecksProbed {
                declared: array(o, "declared", declared_check)?,
                places: string_list(o, "places")?,
                skipped_l: string_list(o, "skipped_l")?,
                skipped_t: string_list(o, "skipped_t")?,
                observations: array(o, "observations", probe_observation)?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::PlantsFinished => {
            let o = object(
                value,
                "event",
                &["event", "observations", "guarded", "usage"],
            )?;
            BuildEvent::PlantsFinished {
                observations: array(o, "observations", observation)?,
                guarded: string_list(o, "guarded")?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::Adopted => {
            let o = object(value, "event", &["event", "config", "usage"])?;
            BuildEvent::Adopted {
                config: evidence_ref(o, "config")?,
                usage: usage(o)?,
            }
        }
        BuildEventKind::JobFailed => {
            let o = object(value, "event", &["event", "detail", "usage"])?;
            BuildEvent::JobFailed {
                detail: string(o, "detail")?,
                usage: usage(o)?,
            }
        }
    };
    Ok(event)
}

// ---------------------------------------------------------------- Lines

/// The header line of a new build log, without its `\n`.
pub(crate) fn header_line(id: &BuildId, start: &BuildStart) -> Result<Vec<u8>, Unwritable> {
    let want = (id.clone(), start.clone());
    checked_line(&encode_header(id, start), &want, decode_header)
}

/// The line of a build event, without its `\n`.
pub(crate) fn event_line(event: &BuildEvent) -> Result<Vec<u8>, Unwritable> {
    checked_line(&encode_event(event), event, decode_event)
}

/// The header of a stored build log.
pub(crate) fn read_header(line: &[u8]) -> Decoded<(BuildId, BuildStart)> {
    read_line(line, decode_header, |(id, start)| encode_header(id, start))
}

/// One stored build event.
pub(crate) fn read_event(line: &[u8]) -> Decoded<BuildEvent> {
    read_line(line, decode_event, encode_event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{MAX_DEPTH, MAX_LINE_BYTES, MAX_VALUES};
    use boneli_domain::build_judge::{GUARD_RUNS, PLANT_RUNS};
    use boneli_domain::{CommitSha, EvidenceRef, Transcript, Usage};
    use boneli_json::Limits;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sha() -> CommitSha {
        CommitSha::parse(SHA).expect("sha")
    }

    fn reference(text: &str) -> EvidenceRef {
        EvidenceRef::parse(text).expect("reference")
    }

    /// Texts a serializer tends to break, as the run codec's tests use.
    fn texts() -> Vec<String> {
        [
            "",
            "\u{0}",
            "\u{FEFF}x",
            "a\rb",
            "\u{7F}",
            "\u{2028}\u{2029}",
            "\"",
            "\\",
            "\n",
            "\u{1F600}\u{10FFFF}",
            "plain",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    fn usages() -> [Usage; 3] {
        [
            Usage::default(),
            Usage {
                cost_micro_usd: u64::MAX,
                duration_ms: u64::MAX,
            },
            Usage {
                cost_micro_usd: 1,
                duration_ms: 2,
            },
        ]
    }

    /// The values from `first` on, each giving the next through `next`.
    /// Each `next` below matches every variant, so a new variant does not
    /// compile until it is in its chain.
    fn chain<T>(first: T, next: impl Fn(&T) -> Option<T>) -> Vec<T> {
        let mut all = Vec::new();
        let mut at = Some(first);
        while let Some(value) = at {
            at = next(&value);
            all.push(value);
        }
        all
    }

    fn every_kind() -> Vec<BuildEventKind> {
        chain(BuildEventKind::Requested, |k| match k {
            BuildEventKind::Requested => Some(BuildEventKind::ProposalWritten),
            BuildEventKind::ProposalWritten => Some(BuildEventKind::TrialFinished),
            BuildEventKind::TrialFinished => Some(BuildEventKind::ConfirmationFinished),
            BuildEventKind::ConfirmationFinished => Some(BuildEventKind::ChecksProbed),
            BuildEventKind::ChecksProbed => Some(BuildEventKind::PlantsFinished),
            BuildEventKind::PlantsFinished => Some(BuildEventKind::Adopted),
            BuildEventKind::Adopted => Some(BuildEventKind::JobFailed),
            BuildEventKind::JobFailed => None,
        })
    }

    fn every_step() -> Vec<TrialStep> {
        chain(TrialStep::Check, |s| match s {
            TrialStep::Check => Some(TrialStep::Prepare),
            TrialStep::Prepare => Some(TrialStep::Open),
            TrialStep::Open => Some(TrialStep::Integrity),
            TrialStep::Integrity => Some(TrialStep::Baseline),
            TrialStep::Baseline => Some(TrialStep::Planted),
            TrialStep::Planted => None,
        })
    }

    fn every_pod() -> Vec<PlantPod> {
        chain(PlantPod::PassFail, |p| match p {
            PlantPod::PassFail => Some(PlantPod::Unhandled),
            PlantPod::Unhandled => Some(PlantPod::Guard(GuardArm::None)),
            PlantPod::Guard(arm) => match arm {
                GuardArm::None => Some(PlantPod::Guard(GuardArm::Crash)),
                GuardArm::Crash => Some(PlantPod::Guard(GuardArm::Idle)),
                GuardArm::Idle => Some(PlantPod::Guard(GuardArm::Late)),
                GuardArm::Late => Some(PlantPod::Guard(GuardArm::Restart)),
                GuardArm::Restart => None,
            },
        })
    }

    fn every_case() -> Vec<PlantCase> {
        chain(PlantCase::Pass, |c| match c {
            PlantCase::Pass => Some(PlantCase::Fail),
            PlantCase::Fail => Some(PlantCase::Flaky),
            PlantCase::Flaky => Some(PlantCase::Snapshot),
            PlantCase::Snapshot => Some(PlantCase::Unhandled),
            PlantCase::Unhandled => Some(PlantCase::Todo),
            PlantCase::Todo => Some(PlantCase::Worker),
            PlantCase::Worker => Some(PlantCase::Crawler),
            PlantCase::Crawler => Some(PlantCase::Crash),
            PlantCase::Crash => Some(PlantCase::Idle),
            PlantCase::Idle => Some(PlantCase::Late),
            PlantCase::Late => None,
        })
    }

    fn every_outcome() -> Vec<PlantedOutcome> {
        chain(PlantedOutcome::Passed, |o| match o {
            PlantedOutcome::Passed => Some(PlantedOutcome::Failed),
            PlantedOutcome::Failed => Some(PlantedOutcome::Errored),
            PlantedOutcome::Errored => Some(PlantedOutcome::Skipped),
            PlantedOutcome::Skipped => None,
        })
    }

    fn every_check() -> Vec<CodeCheck> {
        chain(CodeCheck::Lint, |c| match c {
            CodeCheck::Lint => Some(CodeCheck::Typecheck),
            CodeCheck::Typecheck => None,
        })
    }

    fn every_probe_pod() -> Vec<ProbePod> {
        chain(ProbePod::L, |p| match p {
            ProbePod::L => Some(ProbePod::T),
            ProbePod::T => None,
        })
    }

    fn every_check_outcome() -> Vec<CodeCheckOutcome> {
        chain(CodeCheckOutcome::Clean, |o| match o {
            CodeCheckOutcome::Clean => Some(CodeCheckOutcome::Findings),
            CodeCheckOutcome::Findings => Some(CodeCheckOutcome::Broken),
            CodeCheckOutcome::Broken => None,
        })
    }

    /// Every exit status, each number at its edges.
    fn every_status() -> Vec<ExitStatus> {
        let mut all = Vec::new();
        for n in [0, 1, -1, i32::MAX, i32::MIN] {
            all.push(ExitStatus::Code(n));
            all.push(ExitStatus::Signal(n));
        }
        all.push(ExitStatus::TimedOut);
        // The chain matches every variant, so a new one does not compile
        // until it is here.
        for status in &all {
            match status {
                ExitStatus::Code(_) | ExitStatus::Signal(_) | ExitStatus::TimedOut => {}
            }
        }
        all
    }

    /// Every shape of a probe run: refused with every text, ran with every
    /// status, every outcome and every text.
    fn every_probe_run() -> Vec<ProbeRun> {
        let mut all: Vec<ProbeRun> = texts()
            .into_iter()
            .map(|detail| ProbeRun::Refused { detail })
            .collect();
        let t = texts();
        for (k, status) in every_status().into_iter().enumerate() {
            for outcome in every_check_outcome() {
                all.push(ProbeRun::Ran {
                    status,
                    outcome,
                    tail: t[k % t.len()].clone(),
                });
            }
        }
        all
    }

    /// Every selection: `Suite`, `Single` of every case, `File`.
    fn every_selection() -> Vec<PlantSelection> {
        let mut all = Vec::new();
        let mut at = Some(PlantSelection::Suite);
        while let Some(selection) = at {
            all.push(selection);
            at = match selection {
                PlantSelection::Suite => Some(PlantSelection::Single(PlantCase::Pass)),
                PlantSelection::Single(case) => {
                    let cases = every_case();
                    let k = cases.iter().position(|c| *c == case).unwrap_or(0);
                    Some(
                        cases
                            .get(k + 1)
                            .map_or(PlantSelection::File, |c| PlantSelection::Single(*c)),
                    )
                }
                PlantSelection::File => None,
            };
        }
        all
    }

    /// Every shape of every planted run: no report, refused with every
    /// text, ran green and not, with no suite and several, no case and
    /// every case with every outcome, duplicates kept.
    fn every_plant_run() -> Vec<PlantRun> {
        let mut all = vec![PlantRun::NoReport];
        all.extend(
            texts()
                .into_iter()
                .map(|detail| PlantRun::Refused { detail }),
        );
        all.extend(texts().into_iter().map(|detail| PlantRun::FileFailedAlone {
            detail,
            exits: vec![],
        }));
        // The guard's words (ADR-105, D8): every line, and every case
        // with the codes at both ends and between, a case twice kept.
        all.extend(
            chain(GuardLine::HeldNoFile, |l| match l {
                GuardLine::HeldNoFile => Some(GuardLine::ForcedExit),
                GuardLine::ForcedExit => None,
            })
            .into_iter()
            .map(|line| PlantRun::GuardStopped { line }),
        );
        let mut cases = Vec::new();
        for case in every_case() {
            for outcome in every_outcome() {
                cases.push((case, outcome));
            }
        }
        cases.push(cases[0]);
        for green in [true, false] {
            all.push(PlantRun::Ran {
                green,
                suites: vec![],
                cases: vec![],
                unplanted_failures: 0,
                exits: vec![],
            });
            all.push(PlantRun::Ran {
                green,
                suites: texts(),
                cases: cases.clone(),
                unplanted_failures: u64::MAX,
                exits: vec![],
            });
        }
        all
    }

    /// Every shape of the guard's codes (ADR-105, D8): every case with the
    /// codes at both ends and between, a case twice kept, on a file that
    /// failed alone and on runs green and not. Each run once, in an event
    /// of its own: under every pod and selection they pass `MAX_VALUES`.
    fn every_exits_run() -> Vec<PlantRun> {
        let mut exits = Vec::new();
        for case in every_case() {
            for code in [0, 1, 143, u8::MAX] {
                exits.push((case, code));
            }
        }
        exits.push(exits[0]);
        let mut all = vec![PlantRun::FileFailedAlone {
            detail: String::from("d"),
            exits: exits.clone(),
        }];
        for green in [true, false] {
            all.push(PlantRun::Ran {
                green,
                suites: vec![],
                cases: vec![],
                unplanted_failures: 0,
                exits: exits.clone(),
            });
        }
        all
    }

    /// One event of every kind and every shape of its payload, with every
    /// value of every enum it holds.
    fn every_event() -> Vec<BuildEvent> {
        let t = texts();
        let [zero, max, small] = usages();
        let plans = |n: usize| -> Vec<SuitePlan> {
            t.iter()
                .take(n)
                .map(|s| SuitePlan {
                    suite: s.clone(),
                    runner: format!("{s}r"),
                })
                .collect()
        };
        let counts: Vec<(String, u64)> = t
            .iter()
            .zip([0, 1, u64::MAX].into_iter().cycle())
            .map(|(s, n)| (s.clone(), n))
            .collect();
        let exemption = |s: &str| ExemptionRecord {
            container: format!("c{s}"),
            image: format!("i{s}"),
            digest: format!("d{s}"),
            registry: format!("r{s}"),
            scope: s.to_owned(),
        };
        let egress = EgressSummary {
            log: reference("sha256:egress"),
            connections: counts.clone(),
            refused: t.clone(),
            refused_left_out: u64::MAX,
        };
        let mut events = vec![
            BuildEvent::Requested {
                commit: sha(),
                source: BuildSource::Agent,
            },
            BuildEvent::Requested {
                commit: sha(),
                source: BuildSource::Operator {
                    config: reference("sha256:op\u{0}\""),
                },
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config {
                    config: reference("sha256:cfg"),
                    suites: plans(0),
                },
                transcript: Transcript::NotProduced,
                usage: zero,
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config {
                    config: reference("sha256:cfg"),
                    suites: plans(t.len()),
                },
                transcript: Transcript::Stored(reference("sha256:t\u{0}\"")),
                usage: max,
            },
        ];
        for text in &t {
            events.push(BuildEvent::ProposalWritten {
                proposal: Proposal::Question { text: text.clone() },
                transcript: Transcript::NotStored,
                usage: small,
            });
            events.push(BuildEvent::JobFailed {
                detail: text.clone(),
                usage: small,
            });
        }
        let mut results = Vec::new();
        for (k, step) in every_step().into_iter().enumerate() {
            results.push(TrialResult::Refused {
                step,
                detail: t[k % t.len()].clone(),
            });
        }
        results.push(TrialResult::Green { passed: vec![] });
        results.push(TrialResult::Green {
            passed: counts.clone(),
        });
        for (k, result) in results.iter().enumerate() {
            events.push(BuildEvent::TrialFinished {
                exemptions: match k % 3 {
                    0 => vec![],
                    1 => vec![exemption("")],
                    _ => t.iter().map(|s| exemption(s)).collect(),
                },
                egress: (k % 2 == 0).then(|| egress.clone()),
                result: result.clone(),
                usage: usages()[k % 3],
            });
            events.push(BuildEvent::ConfirmationFinished {
                run: [0, 2, 3, u32::MAX][k % 4],
                result: result.clone(),
                usage: usages()[(k + 1) % 3],
            });
        }
        events.push(BuildEvent::TrialFinished {
            exemptions: vec![],
            egress: Some(EgressSummary {
                log: reference("sha256:e2"),
                connections: vec![],
                refused: vec![],
                refused_left_out: 0,
            }),
            result: TrialResult::Green { passed: vec![] },
            usage: zero,
        });
        let mut observations = Vec::new();
        let runs = every_plant_run();
        let mut k = 0;
        for pod in every_pod() {
            for selection in every_selection() {
                for run in &runs {
                    observations.push(PlantObservation {
                        suite: t[k % t.len()].clone(),
                        pod,
                        selection,
                        run: run.clone(),
                    });
                    k += 1;
                }
            }
        }
        events.push(BuildEvent::PlantsFinished {
            observations,
            guarded: vec![t[0].clone(), t[1 % t.len()].clone()],
            usage: max,
        });
        events.push(BuildEvent::PlantsFinished {
            observations: every_exits_run()
                .into_iter()
                .map(|run| PlantObservation {
                    suite: t[0].clone(),
                    pod: PlantPod::Guard(GuardArm::Crash),
                    selection: PlantSelection::File,
                    run,
                })
                .collect(),
            guarded: vec![t[0].clone()],
            usage: small,
        });
        events.push(BuildEvent::PlantsFinished {
            observations: vec![],
            guarded: vec![],
            usage: zero,
        });
        let mut probes = Vec::new();
        let runs = every_probe_run();
        let mut k = 0;
        for check in every_check() {
            for pod in every_probe_pod() {
                for run in &runs {
                    probes.push(ProbeObservation {
                        check,
                        pod,
                        run: run.clone(),
                    });
                    k += 1;
                }
            }
        }
        assert!(k > 0);
        events.push(BuildEvent::ChecksProbed {
            declared: every_check()
                .into_iter()
                .flat_map(|check| {
                    [true, false].map(|after_setup| DeclaredCheck { check, after_setup })
                })
                .collect(),
            places: t.clone(),
            skipped_l: t.clone(),
            skipped_t: vec![],
            observations: probes,
            usage: max,
        });
        events.push(BuildEvent::ChecksProbed {
            declared: vec![],
            places: vec![],
            skipped_l: vec![],
            skipped_t: t.clone(),
            observations: vec![],
            usage: zero,
        });
        events.push(BuildEvent::Adopted {
            config: reference("sha256:adopted"),
            usage: small,
        });
        events
    }

    /// Every variant of every build event round-trips (ADR-072, D10): the
    /// decoding tables equal the chains, which match every variant; every
    /// kind, step, pod, selection, case, outcome and planted-run shape is
    /// in [`every_event`]; and each event's line reads back through the
    /// canonical check as the same event.
    #[test]
    fn build_log_round_trips_every_variant() {
        assert_eq!(BuildEventKind::ALL.to_vec(), every_kind());
        assert_eq!(TRIAL_STEPS.to_vec(), every_step());
        assert_eq!(PLANT_PODS.to_vec(), every_pod());
        assert_eq!(PlantCase::ALL.to_vec(), every_case());
        assert_eq!(PLANTED_OUTCOMES.to_vec(), every_outcome());
        assert_eq!(every_selection().len(), 13);
        assert_eq!(CodeCheck::ALL.to_vec(), every_check());
        assert_eq!(ProbePod::ALL.to_vec(), every_probe_pod());
        assert_eq!(CHECK_OUTCOMES.to_vec(), every_check_outcome());
        let events = every_event();
        for kind in every_kind() {
            assert!(events.iter().any(|e| e.kind() == kind), "{kind:?}");
        }
        let steps: Vec<TrialStep> = events
            .iter()
            .filter_map(|e| match e {
                BuildEvent::TrialFinished {
                    result: TrialResult::Refused { step, .. },
                    ..
                } => Some(*step),
                _ => None,
            })
            .collect();
        assert_eq!(steps, every_step());
        for event in &events {
            let line = event_line(event).expect("writable");
            assert!(!line.contains(&b'\n'), "{event:?}");
            assert_eq!(read_event(&line).as_ref(), Ok(event));
        }
        for (id, attempts, cost, duration) in [
            ("build-1", 1, 1, 1),
            ("\u{0}\n\"", u32::MAX, u64::MAX, 0),
            ("x", 0, 0, u64::MAX),
        ] {
            let id = BuildId::new(String::from(id)).expect("not blank");
            let start = BuildStart {
                limits: BuildBudget {
                    attempts,
                    budget: Budget {
                        cost_micro_usd: cost,
                        duration_ms: duration,
                    },
                },
            };
            let line = header_line(&id, &start).expect("writable");
            assert_eq!(read_header(&line), Ok((id, start)));
        }
    }

    /// The on-disk format of version 5, pinned: a hand-written log of every
    /// event kind decodes to known events, and encoding them gives the
    /// bytes back exactly.
    /// QA of #274: every leaf name of version 5, spelled out here and not
    /// by the codec's own name functions, so a consistent swap of two
    /// names (which a round trip cannot see) fails: each value is written
    /// as these exact bytes and these bytes read as it.
    #[test]
    fn every_leaf_name_is_pinned() {
        let steps = [
            (TrialStep::Check, "Check"),
            (TrialStep::Prepare, "Prepare"),
            (TrialStep::Open, "Open"),
            (TrialStep::Integrity, "Integrity"),
            (TrialStep::Baseline, "Baseline"),
            (TrialStep::Planted, "Planted"),
        ];
        let pods = [
            (PlantPod::PassFail, r#"{"kind":"PassFail"}"#),
            (PlantPod::Unhandled, r#"{"kind":"Unhandled"}"#),
            (
                PlantPod::Guard(GuardArm::None),
                r#"{"kind":"Guard","arm":"None"}"#,
            ),
            (
                PlantPod::Guard(GuardArm::Crash),
                r#"{"kind":"Guard","arm":"Crash"}"#,
            ),
            (
                PlantPod::Guard(GuardArm::Idle),
                r#"{"kind":"Guard","arm":"Idle"}"#,
            ),
            (
                PlantPod::Guard(GuardArm::Late),
                r#"{"kind":"Guard","arm":"Late"}"#,
            ),
            (
                PlantPod::Guard(GuardArm::Restart),
                r#"{"kind":"Guard","arm":"Restart"}"#,
            ),
        ];
        let cases = [
            (PlantCase::Pass, "Pass"),
            (PlantCase::Fail, "Fail"),
            (PlantCase::Flaky, "Flaky"),
            (PlantCase::Snapshot, "Snapshot"),
            (PlantCase::Unhandled, "Unhandled"),
            (PlantCase::Todo, "Todo"),
            (PlantCase::Worker, "Worker"),
            (PlantCase::Crawler, "Crawler"),
            (PlantCase::Crash, "Crash"),
            (PlantCase::Idle, "Idle"),
            (PlantCase::Late, "Late"),
        ];
        let outcomes = [
            (PlantedOutcome::Passed, "Passed"),
            (PlantedOutcome::Failed, "Failed"),
            (PlantedOutcome::Errored, "Errored"),
            (PlantedOutcome::Skipped, "Skipped"),
        ];
        // Each table holds every variant, in declaration order.
        assert_eq!(steps.map(|(v, _)| v).to_vec(), every_step());
        assert_eq!(pods.map(|(v, _)| v).to_vec(), every_pod());
        assert_eq!(cases.map(|(v, _)| v).to_vec(), every_case());
        assert_eq!(outcomes.map(|(v, _)| v).to_vec(), every_outcome());
        let usage = r#""usage":{"cost_micro_usd":0,"duration_ms":0}"#;
        let pinned = |event: BuildEvent, line: String| {
            assert_eq!(
                String::from_utf8(event_line(&event).expect("fits")).expect("UTF-8"),
                line
            );
            assert_eq!(read_event(line.as_bytes()).expect("reads"), event);
        };
        for (step, name) in steps {
            pinned(
                BuildEvent::TrialFinished {
                    exemptions: vec![],
                    egress: None,
                    result: TrialResult::Refused {
                        step,
                        detail: String::from("d"),
                    },
                    usage: Usage::default(),
                },
                format!(
                    r#"{{"event":"TrialFinished","exemptions":[],"egress":null,"result":{{"kind":"Refused","step":"{name}","detail":"d"}},{usage}}}"#
                ),
            );
        }
        // The transcript's kinds (ADR-069's names, ADR-072 D11).
        let transcripts = [
            (
                Transcript::Stored(EvidenceRef::parse("sha256:t").expect("ref")),
                r#"{"kind":"Stored","reference":"sha256:t"}"#,
            ),
            (Transcript::NotProduced, r#"{"kind":"NotProduced"}"#),
            (Transcript::NotRun, r#"{"kind":"NotRun"}"#),
            (Transcript::NotStored, r#"{"kind":"NotStored"}"#),
        ];
        for (transcript, said) in transcripts {
            pinned(
                BuildEvent::ProposalWritten {
                    proposal: Proposal::Question {
                        text: String::from("q"),
                    },
                    transcript,
                    usage: Usage::default(),
                },
                format!(
                    r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question","text":"q"}},"transcript":{said},{usage}}}"#
                ),
            );
        }
        let observed = |pod, selection, run| BuildEvent::PlantsFinished {
            observations: vec![PlantObservation {
                suite: String::from("s"),
                pod,
                selection,
                run,
            }],
            guarded: vec![String::from("s")],
            usage: Usage::default(),
        };
        let line = |pod: &str, selection: &str, run: &str| {
            format!(
                r#"{{"event":"PlantsFinished","observations":[{{"suite":"s","pod":{pod},"selection":{selection},"run":{run}}}],"guarded":["s"],{usage}}}"#
            )
        };
        let no_report = r#"{"kind":"NoReport"}"#;
        pinned(
            observed(
                PlantPod::Unhandled,
                PlantSelection::Single(PlantCase::Unhandled),
                PlantRun::FileFailedAlone {
                    detail: String::from("d"),
                    exits: vec![],
                },
            ),
            line(
                r#"{"kind":"Unhandled"}"#,
                r#"{"kind":"Single","case":"Unhandled"}"#,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[]}"#,
            ),
        );
        // The guard's words (ADR-105, D8): both lines, and a code the
        // guard's sentence gave for each case.
        for (line_value, said) in [
            (GuardLine::HeldNoFile, "HeldNoFile"),
            (GuardLine::ForcedExit, "ForcedExit"),
        ] {
            pinned(
                observed(
                    PlantPod::Guard(GuardArm::Idle),
                    PlantSelection::File,
                    PlantRun::GuardStopped { line: line_value },
                ),
                line(
                    r#"{"kind":"Guard","arm":"Idle"}"#,
                    r#"{"kind":"File"}"#,
                    &format!(r#"{{"kind":"GuardStopped","line":"{said}"}}"#),
                ),
            );
        }
        for (case, name) in cases {
            pinned(
                observed(
                    PlantPod::Guard(GuardArm::Crash),
                    PlantSelection::Single(PlantCase::Crash),
                    PlantRun::FileFailedAlone {
                        detail: String::from("d"),
                        exits: vec![(case, 255), (case, 0)],
                    },
                ),
                line(
                    r#"{"kind":"Guard","arm":"Crash"}"#,
                    r#"{"kind":"Single","case":"Crash"}"#,
                    &format!(
                        r#"{{"kind":"FileFailedAlone","detail":"d","exits":[{{"case":"{name}","code":255}},{{"case":"{name}","code":0}}]}}"#
                    ),
                ),
            );
        }
        for (pod, name) in pods {
            pinned(
                observed(pod, PlantSelection::Suite, PlantRun::NoReport),
                line(name, r#"{"kind":"Suite"}"#, no_report),
            );
        }
        for (case, name) in cases {
            pinned(
                observed(
                    PlantPod::PassFail,
                    PlantSelection::Single(case),
                    PlantRun::NoReport,
                ),
                line(
                    r#"{"kind":"PassFail"}"#,
                    &format!(r#"{{"kind":"Single","case":"{name}"}}"#),
                    no_report,
                ),
            );
            for (outcome, said) in outcomes {
                pinned(
                    observed(
                        PlantPod::PassFail,
                        PlantSelection::File,
                        PlantRun::Ran {
                            green: false,
                            suites: vec![String::from("s")],
                            cases: vec![(case, outcome)],
                            unplanted_failures: 0,
                            exits: vec![(case, 1)],
                        },
                    ),
                    line(
                        r#"{"kind":"PassFail"}"#,
                        r#"{"kind":"File"}"#,
                        &format!(
                            r#"{{"kind":"Ran","green":false,"suites":["s"],"cases":[{{"case":"{name}","outcome":"{said}"}}],"unplanted_failures":0,"exits":[{{"case":"{name}","code":1}}]}}"#
                        ),
                    ),
                );
            }
        }
        // The probe's names (ADR-080, D8).
        let checks = [
            (CodeCheck::Lint, "Lint"),
            (CodeCheck::Typecheck, "Typecheck"),
        ];
        let probe_pods = [(ProbePod::L, "L"), (ProbePod::T, "T")];
        let check_outcomes = [
            (CodeCheckOutcome::Clean, "Clean"),
            (CodeCheckOutcome::Findings, "Findings"),
            (CodeCheckOutcome::Broken, "Broken"),
        ];
        let statuses = [
            (ExitStatus::Code(-1), r#"{"kind":"Code","code":-1}"#),
            (ExitStatus::Signal(9), r#"{"kind":"Signal","signal":9}"#),
            (ExitStatus::TimedOut, r#"{"kind":"TimedOut"}"#),
        ];
        assert_eq!(checks.map(|(v, _)| v).to_vec(), every_check());
        assert_eq!(probe_pods.map(|(v, _)| v).to_vec(), every_probe_pod());
        assert_eq!(
            check_outcomes.map(|(v, _)| v).to_vec(),
            every_check_outcome()
        );
        let probed = |declared: Vec<DeclaredCheck>, observations: Vec<ProbeObservation>| {
            BuildEvent::ChecksProbed {
                declared,
                places: vec![String::from("p")],
                skipped_l: vec![],
                skipped_t: vec![String::from("p")],
                observations,
                usage: Usage::default(),
            }
        };
        let probe_line = |declared: &str, observations: &str| {
            format!(
                r#"{{"event":"ChecksProbed","declared":[{declared}],"places":["p"],"skipped_l":[],"skipped_t":["p"],"observations":[{observations}],{usage}}}"#
            )
        };
        for (check, name) in checks {
            for (pod, pod_name) in probe_pods {
                for (outcome, said) in check_outcomes {
                    for (status, status_said) in statuses {
                        pinned(
                            probed(
                                vec![DeclaredCheck {
                                    check,
                                    after_setup: true,
                                }],
                                vec![ProbeObservation {
                                    check,
                                    pod,
                                    run: ProbeRun::Ran {
                                        status,
                                        outcome,
                                        tail: String::from("t"),
                                    },
                                }],
                            ),
                            probe_line(
                                &format!(r#"{{"check":"{name}","after_setup":true}}"#),
                                &format!(
                                    r#"{{"check":"{name}","pod":"{pod_name}","run":{{"kind":"Ran","status":{status_said},"outcome":"{said}","tail":"t"}}}}"#
                                ),
                            ),
                        );
                    }
                }
            }
        }
        pinned(
            probed(
                vec![],
                vec![ProbeObservation {
                    check: CodeCheck::Lint,
                    pod: ProbePod::T,
                    run: ProbeRun::Refused {
                        detail: String::from("d"),
                    },
                }],
            ),
            probe_line(
                "",
                r#"{"check":"Lint","pod":"T","run":{"kind":"Refused","detail":"d"}}"#,
            ),
        );
    }

    #[test]
    fn golden_build_log() {
        let golden = concat!(
            r#"{"format":"boneli-build-log","version":5,"build":"build-7","limits":{"attempts":16,"budget":{"cost_micro_usd":1000000,"duration_ms":600000}}}"#,
            "\n",
            r#"{"event":"Requested","commit":"0123456789abcdef0123456789abcdef01234567","source":{"kind":"Agent"}}"#,
            "\n",
            r#"{"event":"ProposalWritten","proposal":{"kind":"Config","config":"sha256:c1","suites":[{"suite":"unit","runner":"vitest"}]},"transcript":{"kind":"Stored","reference":"sha256:t1"},"usage":{"cost_micro_usd":10,"duration_ms":20}}"#,
            "\n",
            r#"{"event":"TrialFinished","exemptions":[{"container":"app","image":"library/node","digest":"sha256:d","registry":"docker.io","scope":"library/"}],"egress":{"log":"sha256:e","connections":[{"host":"registry.npmjs.org","connections":3}],"refused":["evil.example"],"refused_left_out":2},"result":{"kind":"Refused","step":"Planted","detail":"the counted cases did not run once"},"usage":{"cost_micro_usd":0,"duration_ms":30}}"#,
            "\n",
            r#"{"event":"TrialFinished","exemptions":[],"egress":null,"result":{"kind":"Green","passed":[{"suite":"unit","passed":62}]},"usage":{"cost_micro_usd":0,"duration_ms":40}}"#,
            "\n",
            r#"{"event":"ConfirmationFinished","run":2,"result":{"kind":"Green","passed":[{"suite":"unit","passed":61}]},"usage":{"cost_micro_usd":0,"duration_ms":50}}"#,
            "\n",
            r#"{"event":"ChecksProbed","declared":[{"check":"Lint","after_setup":false},{"check":"Typecheck","after_setup":true}],"places":["src/a.ts","lib/b.ts"],"skipped_l":["lib/b.ts"],"skipped_t":["lib/b.ts"],"observations":[{"check":"Lint","pod":"L","run":{"kind":"Ran","status":{"kind":"Code","code":1},"outcome":"Findings","tail":"src/a.ts:1 lint"}},{"check":"Lint","pod":"T","run":{"kind":"Ran","status":{"kind":"Code","code":0},"outcome":"Clean","tail":""}},{"check":"Typecheck","pod":"L","run":{"kind":"Ran","status":{"kind":"TimedOut"},"outcome":"Broken","tail":"..."}},{"check":"Typecheck","pod":"T","run":{"kind":"Refused","detail":"no pod T"}}],"usage":{"cost_micro_usd":0,"duration_ms":55}}"#,
            "\n",
            r#"{"event":"PlantsFinished","observations":[{"suite":"unit","pod":{"kind":"PassFail"},"selection":{"kind":"Single","case":"Flaky"},"run":{"kind":"Ran","green":false,"suites":["unit"],"cases":[{"case":"Flaky","outcome":"Failed"}],"unplanted_failures":0,"exits":[]}},{"suite":"unit","pod":{"kind":"Unhandled"},"selection":{"kind":"File"},"run":{"kind":"NoReport"}},{"suite":"unit","pod":{"kind":"PassFail"},"selection":{"kind":"Suite"},"run":{"kind":"Refused","detail":"no pod"}},{"suite":"unit","pod":{"kind":"Unhandled"},"selection":{"kind":"Single","case":"Unhandled"},"run":{"kind":"FileFailedAlone","detail":"the file failed","exits":[]}},{"suite":"unit","pod":{"kind":"Guard","arm":"Crash"},"selection":{"kind":"Single","case":"Crash"},"run":{"kind":"FileFailedAlone","detail":"the crash file failed","exits":[{"case":"Crash","code":1}]}},{"suite":"unit","pod":{"kind":"Guard","arm":"Late"},"selection":{"kind":"Suite"},"run":{"kind":"GuardStopped","line":"ForcedExit"}},{"suite":"unit","pod":{"kind":"Guard","arm":"Restart"},"selection":{"kind":"Suite"},"run":{"kind":"Ran","green":false,"suites":["unit"],"cases":[{"case":"Todo","outcome":"Skipped"},{"case":"Crash","outcome":"Passed"}],"unplanted_failures":3,"exits":[{"case":"Crash","code":0}]}}],"guarded":["unit"],"usage":{"cost_micro_usd":0,"duration_ms":60}}"#,
            "\n",
            r#"{"event":"Adopted","config":"sha256:a1","usage":{"cost_micro_usd":0,"duration_ms":0}}"#,
            "\n",
            r#"{"event":"ProposalWritten","proposal":{"kind":"Question","text":"which image?"},"transcript":{"kind":"NotStored"},"usage":{"cost_micro_usd":1,"duration_ms":2}}"#,
            "\n",
            r#"{"event":"JobFailed","detail":"the agent's job failed","usage":{"cost_micro_usd":18446744073709551615,"duration_ms":0}}"#,
            "\n",
        );
        let usage = |cost_micro_usd, duration_ms| Usage {
            cost_micro_usd,
            duration_ms,
        };
        let want = vec![
            BuildEvent::Requested {
                commit: sha(),
                source: BuildSource::Agent,
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Config {
                    config: reference("sha256:c1"),
                    suites: vec![SuitePlan {
                        suite: String::from("unit"),
                        runner: String::from("vitest"),
                    }],
                },
                transcript: Transcript::Stored(reference("sha256:t1")),
                usage: usage(10, 20),
            },
            BuildEvent::TrialFinished {
                exemptions: vec![ExemptionRecord {
                    container: String::from("app"),
                    image: String::from("library/node"),
                    digest: String::from("sha256:d"),
                    registry: String::from("docker.io"),
                    scope: String::from("library/"),
                }],
                egress: Some(EgressSummary {
                    log: reference("sha256:e"),
                    connections: vec![(String::from("registry.npmjs.org"), 3)],
                    refused: vec![String::from("evil.example")],
                    refused_left_out: 2,
                }),
                result: TrialResult::Refused {
                    step: TrialStep::Planted,
                    detail: String::from("the counted cases did not run once"),
                },
                usage: usage(0, 30),
            },
            BuildEvent::TrialFinished {
                exemptions: vec![],
                egress: None,
                result: TrialResult::Green {
                    passed: vec![(String::from("unit"), 62)],
                },
                usage: usage(0, 40),
            },
            BuildEvent::ConfirmationFinished {
                run: 2,
                result: TrialResult::Green {
                    passed: vec![(String::from("unit"), 61)],
                },
                usage: usage(0, 50),
            },
            BuildEvent::ChecksProbed {
                declared: vec![
                    DeclaredCheck {
                        check: CodeCheck::Lint,
                        after_setup: false,
                    },
                    DeclaredCheck {
                        check: CodeCheck::Typecheck,
                        after_setup: true,
                    },
                ],
                places: vec![String::from("src/a.ts"), String::from("lib/b.ts")],
                skipped_l: vec![String::from("lib/b.ts")],
                skipped_t: vec![String::from("lib/b.ts")],
                observations: vec![
                    ProbeObservation {
                        check: CodeCheck::Lint,
                        pod: ProbePod::L,
                        run: ProbeRun::Ran {
                            status: ExitStatus::Code(1),
                            outcome: CodeCheckOutcome::Findings,
                            tail: String::from("src/a.ts:1 lint"),
                        },
                    },
                    ProbeObservation {
                        check: CodeCheck::Lint,
                        pod: ProbePod::T,
                        run: ProbeRun::Ran {
                            status: ExitStatus::Code(0),
                            outcome: CodeCheckOutcome::Clean,
                            tail: String::new(),
                        },
                    },
                    ProbeObservation {
                        check: CodeCheck::Typecheck,
                        pod: ProbePod::L,
                        run: ProbeRun::Ran {
                            status: ExitStatus::TimedOut,
                            outcome: CodeCheckOutcome::Broken,
                            tail: String::from("..."),
                        },
                    },
                    ProbeObservation {
                        check: CodeCheck::Typecheck,
                        pod: ProbePod::T,
                        run: ProbeRun::Refused {
                            detail: String::from("no pod T"),
                        },
                    },
                ],
                usage: usage(0, 55),
            },
            BuildEvent::PlantsFinished {
                observations: vec![
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::PassFail,
                        selection: PlantSelection::Single(PlantCase::Flaky),
                        run: PlantRun::Ran {
                            green: false,
                            suites: vec![String::from("unit")],
                            cases: vec![(PlantCase::Flaky, PlantedOutcome::Failed)],
                            unplanted_failures: 0,
                            exits: vec![],
                        },
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::Unhandled,
                        selection: PlantSelection::File,
                        run: PlantRun::NoReport,
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::PassFail,
                        selection: PlantSelection::Suite,
                        run: PlantRun::Refused {
                            detail: String::from("no pod"),
                        },
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::Unhandled,
                        selection: PlantSelection::Single(PlantCase::Unhandled),
                        run: PlantRun::FileFailedAlone {
                            detail: String::from("the file failed"),
                            exits: vec![],
                        },
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::Guard(GuardArm::Crash),
                        selection: PlantSelection::Single(PlantCase::Crash),
                        run: PlantRun::FileFailedAlone {
                            detail: String::from("the crash file failed"),
                            exits: vec![(PlantCase::Crash, 1)],
                        },
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::Guard(GuardArm::Late),
                        selection: PlantSelection::Suite,
                        run: PlantRun::GuardStopped {
                            line: GuardLine::ForcedExit,
                        },
                    },
                    PlantObservation {
                        suite: String::from("unit"),
                        pod: PlantPod::Guard(GuardArm::Restart),
                        selection: PlantSelection::Suite,
                        run: PlantRun::Ran {
                            green: false,
                            suites: vec![String::from("unit")],
                            cases: vec![
                                (PlantCase::Todo, PlantedOutcome::Skipped),
                                (PlantCase::Crash, PlantedOutcome::Passed),
                            ],
                            unplanted_failures: 3,
                            exits: vec![(PlantCase::Crash, 0)],
                        },
                    },
                ],
                guarded: vec![String::from("unit")],
                usage: usage(0, 60),
            },
            BuildEvent::Adopted {
                config: reference("sha256:a1"),
                usage: usage(0, 0),
            },
            BuildEvent::ProposalWritten {
                proposal: Proposal::Question {
                    text: String::from("which image?"),
                },
                transcript: Transcript::NotStored,
                usage: usage(1, 2),
            },
            BuildEvent::JobFailed {
                detail: String::from("the agent's job failed"),
                usage: usage(u64::MAX, 0),
            },
        ];
        let mut lines = golden.split_terminator('\n');
        let (id, start) = read_header(lines.next().expect("header").as_bytes()).expect("header");
        assert_eq!(id.as_str(), "build-7");
        assert_eq!(start.limits.attempts, 16);
        let events: Vec<BuildEvent> = lines
            .map(|l| read_event(l.as_bytes()).expect("event"))
            .collect();
        assert_eq!(events, want);
        let mut encoded = header_line(&id, &start).expect("header");
        encoded.push(b'\n');
        for event in &want {
            encoded.extend(event_line(event).expect("event"));
            encoded.push(b'\n');
        }
        assert_eq!(String::from_utf8(encoded).expect("UTF-8"), golden);
    }

    /// Lines that do not decode exactly fail closed: an unknown variant at
    /// every level, a missing or an extra key, a wrong type, a number
    /// above the `u32` the domain holds, a blank reference or build id, a
    /// commit the domain refuses, and a payload enum written as a string.
    #[test]
    fn malformed_build_lines_fail_closed() {
        let u = r#""usage":{"cost_micro_usd":0,"duration_ms":0}"#;
        let trial = |result: &str| {
            format!(
                r#"{{"event":"TrialFinished","exemptions":[],"egress":null,"result":{result},{u}}}"#
            )
        };
        let plants = |observation: &str| {
            format!(
                r#"{{"event":"PlantsFinished","observations":[{observation}],"guarded":[],{u}}}"#
            )
        };
        let obs = |selection: &str, run: &str| {
            plants(&format!(
                r#"{{"suite":"s","pod":{{"kind":"PassFail"}},"selection":{selection},"run":{run}}}"#
            ))
        };
        let probed = |declared: &str, observation: &str| {
            format!(
                r#"{{"event":"ChecksProbed","declared":[{declared}],"places":["p"],"skipped_l":[],"skipped_t":[],"observations":[{observation}],{u}}}"#
            )
        };
        let ran = |status: &str, outcome: &str| {
            format!(
                r#"{{"check":"Lint","pod":"L","run":{{"kind":"Ran","status":{status},"outcome":"{outcome}","tail":""}}}}"#
            )
        };
        let suite = r#"{"kind":"Suite"}"#;
        let good = [
            probed(
                r#"{"check":"Typecheck","after_setup":true}"#,
                &ran(r#"{"kind":"Code","code":-2147483648}"#, "Broken"),
            ),
            probed(
                "",
                &ran(r#"{"kind":"Signal","signal":2147483647}"#, "Findings"),
            ),
            trial(r#"{"kind":"Refused","step":"Check","detail":"d"}"#),
            trial(r#"{"kind":"Green","passed":[{"suite":"s","passed":0}]}"#),
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[],"cases":[],"unplanted_failures":0,"exits":[]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"Ran","green":false,"suites":[],"cases":[],"unplanted_failures":0,"exits":[{"case":"Crash","code":255},{"case":"Crash","code":0}]}"#,
            ),
            obs(suite, r#"{"kind":"GuardStopped","line":"HeldNoFile"}"#),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Late","code":1}]}"#,
            ),
            format!(
                r#"{{"event":"ConfirmationFinished","run":4294967295,"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
        ];
        for text in &good {
            assert!(read_event(text.as_bytes()).is_ok(), "{text}");
        }
        let bad = [
            String::from(r#"{"event":"Bogus"}"#),
            String::from(r#"{"event":"Requested","commit":"0123","source":{"kind":"Agent"}}"#),
            format!(r#"{{"event":"Requested","commit":"{SHA}","source":{{"kind":"Robot"}}}}"#),
            format!(r#"{{"event":"Requested","commit":"{SHA}","source":"Agent"}}"#),
            format!(
                r#"{{"event":"Requested","commit":"{SHA}","source":{{"kind":"Agent","config":"x"}}}}"#
            ),
            format!(
                r#"{{"event":"Requested","commit":"{SHA}","source":{{"kind":"Operator","config":""}}}}"#
            ),
            format!(r#"{{"event":"Requested","commit":"{SHA}","source":{{"kind":"Operator"}}}}"#),
            format!(r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question"}},{u}}}"#),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question","text":"q"}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question","text":"q"}},"transcript":{{"kind":"Lost"}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question","text":"q"}},"transcript":{{"kind":"Stored","reference":""}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Question","text":"q"}},"transcript":{{"kind":"NotRun","reference":"sha256:t"}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Config","config":"c","suites":[{{"suite":"s"}}]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ProposalWritten","proposal":{{"kind":"Config","config":"c","suites":{{}}}},{u}}}"#
            ),
            trial(r#"{"kind":"Refused","step":"Teardown","detail":"d"}"#),
            trial(r#"{"kind":"Refused","step":"Check"}"#),
            trial(r#"{"kind":"Green","passed":[{"suite":"s","passed":-1}]}"#),
            trial(r#"{"kind":"Green","passed":[["s",1]]}"#),
            trial(r#"{"kind":"Green"}"#),
            format!(
                r#"{{"event":"TrialFinished","exemptions":[],"egress":{{}},"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"TrialFinished","exemptions":[],"egress":{{"log":"l","connections":[{{"host":"h"}}],"refused":[],"refused_left_out":0}},"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"TrialFinished","exemptions":[],"egress":{{"log":"l","connections":[],"refused":[]}},"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"TrialFinished","exemptions":[],"egress":{{"log":"l","connections":[],"refused":[],"refused_left_out":-1}},"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"TrialFinished","exemptions":[{{"container":"c"}}],"egress":null,"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"TrialFinished","egress":null,"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            format!(
                r#"{{"event":"ConfirmationFinished","run":4294967296,"result":{{"kind":"Green","passed":[]}},{u}}}"#
            ),
            obs(r#"{"kind":"Single"}"#, r#"{"kind":"NoReport"}"#),
            obs(
                r#"{"kind":"Single","case":"Other"}"#,
                r#"{"kind":"NoReport"}"#,
            ),
            obs(
                r#"{"kind":"Suite","case":"Pass"}"#,
                r#"{"kind":"NoReport"}"#,
            ),
            obs(r#""Suite""#, r#"{"kind":"NoReport"}"#),
            obs(suite, r#"{"kind":"NoReport","detail":"d"}"#),
            obs(suite, r#"{"kind":"Refused"}"#),
            obs(suite, r#"{"kind":"FileFailedAlone"}"#),
            obs(suite, r#"{"kind":"FileFailedAlone","detail":7}"#),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","green":false}"#,
            ),
            obs(
                suite,
                r#"{"kind":"Ran","green":"false","suites":[],"cases":[]}"#,
            ),
            obs(suite, r#"{"kind":"Ran","green":0,"suites":[],"cases":[]}"#),
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[1],"cases":[]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[],"cases":[{"case":"Pass","outcome":"Timeout"}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[],"cases":[["Pass","Passed"]]}"#,
            ),
            obs(suite, r#"{"kind":"Ran","green":true,"suites":[]}"#),
            plants(
                r#"{"suite":"s","pod":{"kind":"P3"},"selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            // Version 3's pod, a string, and the guard pod's shapes
            // (ADR-105): without its arm, with an unknown arm, with a
            // member more, and a unit pod with an arm.
            plants(
                r#"{"suite":"s","pod":"PassFail","selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            plants(
                r#"{"suite":"s","pod":{"kind":"Guard"},"selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            plants(
                r#"{"suite":"s","pod":{"kind":"Guard","arm":"Keeper"},"selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            plants(
                r#"{"suite":"s","pod":{"kind":"Guard","arm":"None","x":1},"selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            plants(
                r#"{"suite":"s","pod":{"kind":"PassFail","arm":"None"},"selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#,
            ),
            // Version 4's runs, without `exits` (ADR-105, D8), and the
            // guard's words out of shape: a code past `u8`, negative, a
            // fraction or text, an unknown case, a key more or less, a
            // line the domain does not have, and a line with a count.
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[],"cases":[],"unplanted_failures":0}"#,
            ),
            obs(suite, r#"{"kind":"FileFailedAlone","detail":"d"}"#),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash","code":256}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash","code":-1}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash","code":1.5}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash","code":"1"}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Keeper","code":1}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash"}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[{"case":"Crash","code":1,"signal":9}]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"FileFailedAlone","detail":"d","exits":[["Crash",1]]}"#,
            ),
            obs(
                suite,
                r#"{"kind":"Ran","green":true,"suites":[],"cases":[],"unplanted_failures":0,"exits":{}}"#,
            ),
            obs(suite, r#"{"kind":"GuardStopped"}"#),
            obs(suite, r#"{"kind":"GuardStopped","line":"Held"}"#),
            obs(
                suite,
                r#"{"kind":"GuardStopped","line":"HeldNoFile","count":1}"#,
            ),
            obs(suite, r#"{"kind":"GuardStopped","line":1}"#),
            // Without `guarded`, as version 3 wrote it, and with a number in it.
            format!(r#"{{"event":"PlantsFinished","observations":[],{u}}}"#),
            format!(r#"{{"event":"PlantsFinished","observations":[],"guarded":[1],{u}}}"#),
            plants(r#"{"suite":"s","selection":{"kind":"Suite"},"run":{"kind":"NoReport"}}"#),
            format!(r#"{{"event":"Adopted","config":"",{u}}}"#),
            String::from(r#"{"event":"Adopted","config":"c"}"#),
            probed(r#"{"check":"Lint","after_setup":"no"}"#, ""),
            probed(r#"{"check":"Format","after_setup":true}"#, ""),
            probed(r#"{"check":"Lint"}"#, ""),
            probed(r#""Lint""#, ""),
            probed(
                "",
                r#"{"check":"Lint","pod":"P","run":{"kind":"Refused","detail":"d"}}"#,
            ),
            probed(
                "",
                r#"{"check":"Lint","run":{"kind":"Refused","detail":"d"}}"#,
            ),
            probed("", r#"{"check":"Lint","pod":"L","run":{"kind":"Refused"}}"#),
            probed(
                "",
                r#"{"check":"Lint","pod":"L","run":{"kind":"Lost","detail":"d"}}"#,
            ),
            probed("", &ran(r#"{"kind":"Code","code":2147483648}"#, "Clean")),
            probed("", &ran(r#"{"kind":"Code","code":-2147483649}"#, "Clean")),
            probed("", &ran(r#"{"kind":"Code","code":1.5}"#, "Clean")),
            probed("", &ran(r#"{"kind":"Code"}"#, "Clean")),
            probed("", &ran(r#"{"kind":"Code","signal":1}"#, "Clean")),
            probed("", &ran(r#"{"kind":"TimedOut","code":1}"#, "Clean")),
            probed("", &ran(r#"{"kind":"Killed"}"#, "Clean")),
            probed("", &ran(r#""TimedOut""#, "Clean")),
            probed("", &ran(r#"{"kind":"TimedOut"}"#, "Passed")),
            probed(
                "",
                r#"{"check":"Lint","pod":"L","run":{"kind":"Ran","status":{"kind":"TimedOut"},"outcome":"Clean"}}"#,
            ),
            format!(
                r#"{{"event":"ChecksProbed","declared":[],"places":[],"skipped_l":[],"observations":[],{u}}}"#
            ),
            format!(
                r#"{{"event":"ChecksProbed","declared":[],"places":[1],"skipped_l":[],"skipped_t":[],"observations":[],{u}}}"#
            ),
            format!(r#"{{"event":"JobFailed","detail":"d",{u},"transcript":{{"kind":"NotRun"}}}}"#),
        ];
        for text in &bad {
            assert!(read_event(text.as_bytes()).is_err(), "{text}");
        }
        let header = r#"{"format":"boneli-build-log","version":5,"build":"b","limits":{"attempts":1,"budget":{"cost_micro_usd":1,"duration_ms":1}}}"#;
        assert!(read_header(header.as_bytes()).is_ok());
        for text in [
            header.replace("\"b\"", "\"\""),
            header.replace("\"b\"", "\"\u{200B}\""),
            header.replace(":1,\"budget\"", ":4294967296,\"budget\""),
            header.replace("\"attempts\":1,", ""),
            // Version 1, from before the probe (ADR-080, D8), version 2, from
            // before `FileFailedAlone` (ADR-096, D8), version 3, from before
            // the guard pod (ADR-105), version 4, from before the guard's
            // words (ADR-105, D8), and the next.
            header.replace("\"version\":5", "\"version\":1"),
            header.replace("\"version\":5", "\"version\":2"),
            header.replace("\"version\":5", "\"version\":3"),
            header.replace("\"version\":5", "\"version\":4"),
            header.replace("\"version\":5", "\"version\":6"),
            header.replace("boneli-build-log", "boneli-run-log"),
        ] {
            assert!(read_header(text.as_bytes()).is_err(), "{text}");
        }
    }

    /// A run log's lines are not a build log's and the other way round:
    /// the headers name another format, and the one event name both kinds
    /// share, `JobFailed`, differs by the run's transcript.
    #[test]
    fn run_and_build_lines_do_not_cross() {
        let id = BuildId::new(String::from("same")).expect("id");
        let start = BuildStart {
            limits: BuildBudget {
                attempts: 1,
                budget: Budget {
                    cost_micro_usd: 1,
                    duration_ms: 1,
                },
            },
        };
        let header = header_line(&id, &start).expect("header");
        assert!(super::super::read_header(&header).is_err());
        let run_header = super::super::header_line(
            &boneli_domain::RunId::new(String::from("same")),
            &boneli_app::RunStart {
                budget: start.limits.budget,
                previous: None,
            },
        )
        .expect("run header");
        assert!(read_header(&run_header).is_err());
        let failed = event_line(&BuildEvent::JobFailed {
            detail: String::from("d"),
            usage: Usage::default(),
        })
        .expect("line");
        assert!(super::super::read_event(&failed).is_err());
        let run_failed = super::super::event_line(&boneli_domain::RunEvent::JobFailed {
            detail: String::from("d"),
            usage: Usage::default(),
            transcript: boneli_domain::Transcript::NotRun,
        })
        .expect("run line");
        assert!(read_event(&run_failed).is_err());
    }

    /// The deepest build line, measured on the parser, is the run log's
    /// limit: a planted case in a `PlantsFinished` event parses at
    /// `MAX_DEPTH` and not one level lower, so the build log needs no
    /// limit of its own (ADR-072, D10).
    #[test]
    fn build_schema_depth_is_the_run_logs() {
        let deepest = |line: &[u8]| {
            (1..=MAX_DEPTH)
                .find(|&d| {
                    let limits = Limits::new(MAX_LINE_BYTES, d, MAX_VALUES).expect("limits");
                    boneli_json::parse(line, &limits).is_ok()
                })
                .expect("parses within MAX_DEPTH")
        };
        let mut max = 0;
        for event in every_event() {
            max = max.max(deepest(&event_line(&event).expect("writable")));
        }
        let start = BuildStart {
            limits: BuildBudget {
                attempts: 1,
                budget: Budget {
                    cost_micro_usd: 1,
                    duration_ms: 1,
                },
            },
        };
        let header = header_line(&BuildId::new(String::from("b")).expect("id"), &start);
        let header_depth = deepest(&header.expect("header"));
        assert_eq!(header_depth, 3);
        assert_eq!(max, MAX_DEPTH);
    }

    /// The largest details the use case writes fit a line (ADR-072, D10):
    /// a `JobFailed` or a refused trial with a detail at `cap_detail`'s
    /// bound of every byte escaped to 6, and a `PlantsFinished` of 16
    /// suites × (9 + 12) planted runs, P3's included (ADR-105), each the
    /// file's own failure alone, the longest run (ADR-105 D8), with a
    /// detail at `MAX_PLANT_DETAIL_BYTES` (3,584 bytes), `MAX_PLANT_EXITS`
    /// codes of 255 for the longest case name, and a suite name at 63
    /// bytes, and 16 guarded suites, all escaped: 3,584 is the largest
    /// multiple of 512 bytes that fits, 4,096 does not.
    #[test]
    fn capped_details_fit_a_line() {
        let cap = boneli_app::MAX_DETAIL_BYTES;
        let max = Usage {
            cost_micro_usd: u64::MAX,
            duration_ms: u64::MAX,
        };
        let failed = event_line(&BuildEvent::JobFailed {
            detail: "\u{1}".repeat(cap),
            usage: max,
        })
        .expect("fits");
        assert_eq!(failed.len(), 6 * cap + 116);
        let refused = event_line(&BuildEvent::TrialFinished {
            exemptions: vec![],
            egress: None,
            result: TrialResult::Refused {
                step: TrialStep::Prepare,
                detail: "\u{1}".repeat(cap),
            },
            usage: max,
        })
        .expect("fits");
        assert_eq!(MAX_LINE_BYTES - refused.len(), 2_096_957);
        let plants = |detail: usize| {
            let observations: Vec<PlantObservation> = (0..boneli_app::MAX_BUILD_SUITES
                * (PLANT_RUNS + GUARD_RUNS))
                .map(|_| PlantObservation {
                    suite: "\u{1}".repeat(boneli_app::MAX_BUILD_NAME_BYTES),
                    pod: PlantPod::Guard(GuardArm::Restart),
                    selection: PlantSelection::Single(PlantCase::Snapshot),
                    run: PlantRun::FileFailedAlone {
                        detail: "\u{1}".repeat(detail),
                        exits: vec![(PlantCase::Unhandled, u8::MAX); boneli_app::MAX_PLANT_EXITS],
                    },
                })
                .collect();
            event_line(&BuildEvent::PlantsFinished {
                observations,
                guarded: vec![
                    "\u{1}".repeat(boneli_app::MAX_BUILD_NAME_BYTES);
                    boneli_app::MAX_BUILD_SUITES
                ],
                usage: max,
            })
        };
        assert_eq!(boneli_app::MAX_PLANT_DETAIL_BYTES, 7 * 512);
        let at = plants(boneli_app::MAX_PLANT_DETAIL_BYTES).expect("fits");
        assert_eq!(at.len(), 7_442_922);
        assert!(plants(8 * 512).is_err());
    }

    /// No error of the build codec carries content: a marker in a key, a
    /// value, a variant name or a malformed line never reaches its text.
    #[test]
    fn build_malformed_never_echoes_content() {
        const MARK: &str = "MARK-5b07";
        let lines = [
            format!("{{\"event\":\"{MARK}\"}}"),
            format!("{{\"event\":\"Adopted\",\"config\":\"x\",\"{MARK}\":1}}"),
            format!(
                "{{\"event\":\"TrialFinished\",\"exemptions\":[],\"egress\":null,\"result\":{{\"kind\":\"Refused\",\"step\":\"{MARK}\",\"detail\":\"d\"}},\"usage\":{{\"cost_micro_usd\":0,\"duration_ms\":0}}}}"
            ),
            MARK.to_owned(),
        ];
        for line in lines {
            let error = read_event(line.as_bytes()).expect_err("malformed");
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains(MARK), "{shown}");
        }
        let header = format!("{{\"format\":\"{MARK}\"}}");
        let error = read_header(header.as_bytes()).expect_err("malformed");
        assert!(!format!("{error} {error:?}").contains(MARK));
    }
}
