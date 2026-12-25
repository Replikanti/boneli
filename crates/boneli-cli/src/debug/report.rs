//! What `boneli debug` stores as its summary and prints (ADR-114, D7):
//! one JSON object of `format` 1 and `kind` `"debug"`, and one line on
//! standard output.
//!
//! The summary names what the run did and where its evidence is: the
//! outcome, every reference the forge returned (so a pull request that
//! exists is reported even when the run log could not record it), the
//! first failure with its stage and origin, the cleanup, the
//! repository, the base and the replica's own commit, the budget and what
//! was spent, the patch limits, the base check, the gates as the stored
//! run log has them, how much of a suite the gates' baseline ran when the
//! configuration declares a part of it, the declared code checks and who declared them, the
//! egress logs (the prepare's, then one per job), the adapter's records
//! of the jobs, the run's transcripts, the prepare's exemptions and the
//! layers' disk before and after the release.
//!
//! It holds no token and no transcript text, and no ticket text: the
//! ticket is the run log's, and a transcript is a reference into the
//! store the line names. Values the domain types carry are rendered by
//! their variant (`snake_case`) and, where a variant carries data, the
//! data's `Debug` text, which escapes every control character.

use std::fmt::Debug;
use std::path::Path;

use boneli_agent_claude_code::JobRecord;
use boneli_app::{BaselineScope, CheckCommand, CodeCheck, ForgeRef, ImageOrigin, PulledExemption};
use boneli_domain::{
    Budget, CitationStatus, CodeCheckStatus, EvidenceRef, FixChecks, JobTranscript, Outcome,
    Overrun, PatchCheck, PatchLimits, RunEvent, TestStatus, Transcript, Usage,
};
use boneli_json::{Object, Value};
use boneli_sandbox_linux::LayerDisk;
use boneli_verifier_replica::BaseCheck;

use crate::log::{self, Level, Log};

use crate::stages::{Failure, Origin};

use super::DebugPlan;

/// The egress logs of a debug run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressLogs {
    /// The prepare's.
    pub prepare: Option<EvidenceRef>,
    /// One per job that opened a session, by the job's phase name, in
    /// order.
    pub jobs: Vec<(String, Option<EvidenceRef>)>,
}

/// The gates as the stored run log records them; `None` for a gate the
/// run did not reach.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gates {
    /// `ReproductionChecked`.
    pub reproduction: Option<TestStatus>,
    /// `CitationsChecked`.
    pub citations: Option<Vec<CitationStatus>>,
    /// `PatchChecked`.
    pub patch: Option<PatchCheck>,
    /// `FixVerified`.
    pub fix: Option<FixChecks>,
}

impl Gates {
    /// The gates of the run log `events`.
    pub fn of(events: &[RunEvent]) -> Gates {
        let mut gates = Gates::default();
        for event in events {
            match event {
                RunEvent::ReproductionChecked { status, .. } => gates.reproduction = Some(*status),
                RunEvent::CitationsChecked { results, .. } => {
                    gates.citations = Some(results.clone());
                }
                RunEvent::PatchChecked { check, .. } => gates.patch = Some(check.clone()),
                RunEvent::FixVerified { checks, .. } => gates.fix = Some(*checks),
                _ => {}
            }
        }
        gates
    }
}

/// What `boneli debug` stores as its summary.
#[derive(Clone, Debug)]
pub struct DebugSummary {
    /// The run's id.
    pub run: String,
    /// `--dry-run`.
    pub dry_run: bool,
    /// How the run ended; `None` when it ended before `DebugTicket`
    /// finished it.
    pub outcome: Option<Outcome>,
    /// Whose a `JobFailed` outcome is, as the CLI saw it (ADR-087).
    pub job_origin: Option<Origin>,
    /// Every reference the forge returned, in order, whatever the run did
    /// after it.
    pub forge: Vec<ForgeReference>,
    /// The first failure of a stage, `None` when every stage ran.
    pub failure: Option<Failure>,
    /// Problems of the cleanup and of the report itself.
    pub cleanup: Vec<String>,
    /// `[repository] url`.
    pub repository: String,
    /// `--base`.
    pub base: String,
    /// `[repository] commit`, reported only.
    pub replica_commit: String,
    /// `--previous`.
    pub previous: Option<String>,
    /// The budget.
    pub budget: Budget,
    /// What the run's jobs spent.
    pub spent: Option<Usage>,
    /// The patch limits.
    pub patch_limits: PatchLimits,
    /// The base check, when it ran to a verdict.
    pub base_check: Option<BaseCheck>,
    /// Who wrote the replica configuration, so who declared its checks.
    pub declared_by: ImageOrigin,
    /// The declared code checks, as the prepared layer's configuration
    /// states them.
    pub check_commands: Vec<CheckCommand>,
    /// The gates.
    pub gates: Gates,
    /// The suites whose baseline ran a declared part only (ADR-125, D1);
    /// empty when none does, and then the summary has no such key.
    pub baseline_scope: Vec<BaselineScope>,
    /// The egress logs.
    pub egress_logs: EgressLogs,
    /// The adapter's records of the jobs.
    pub jobs: Vec<JobRecord>,
    /// The run's transcripts (`Run::transcripts`).
    pub transcripts: Vec<JobTranscript>,
    /// The prepare's exemptions.
    pub exemptions: Vec<PulledExemption>,
    /// The layers' disk before the release.
    pub disk_before: Option<LayerDisk>,
    /// As `disk_before`, after.
    pub disk_after: Option<LayerDisk>,
}

/// A reference the forge returned: a pull request or a triage comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeReference {
    /// `pull_request` or `questions`.
    pub call: &'static str,
    /// The forge's reference.
    pub reference: ForgeRef,
}

impl DebugSummary {
    /// The summary of `plan` before anything ran.
    pub fn new(plan: &DebugPlan) -> DebugSummary {
        DebugSummary {
            run: plan.run.as_str().to_owned(),
            dry_run: plan.dry_run,
            outcome: None,
            job_origin: None,
            forge: Vec::new(),
            failure: None,
            cleanup: Vec::new(),
            repository: plan.repo.as_str().to_owned(),
            base: plan.base.as_str().to_owned(),
            replica_commit: plan.replica_commit.as_str().to_owned(),
            previous: plan.previous.as_ref().map(|p| p.as_str().to_owned()),
            budget: plan.budget,
            spent: None,
            patch_limits: plan.patch_limits,
            base_check: None,
            declared_by: plan.replica.origin,
            check_commands: Vec::new(),
            gates: Gates::default(),
            baseline_scope: Vec::new(),
            egress_logs: EgressLogs::default(),
            jobs: Vec::new(),
            transcripts: Vec::new(),
            exemptions: Vec::new(),
            disk_before: None,
            disk_after: None,
        }
    }

    /// Whether the run did what it was asked (ADR-114, D9): it delivered,
    /// or triage asked questions, with no failure and no cleanup problem.
    pub fn held(&self) -> bool {
        self.failure.is_none()
            && self.cleanup.is_empty()
            && matches!(
                self.outcome,
                Some(Outcome::Delivered { .. } | Outcome::NeedsInformation { .. })
            )
    }

    /// The outcome's name, `none` before `DebugTicket` finished.
    pub fn outcome_name(&self) -> &'static str {
        match &self.outcome {
            None => "none",
            Some(Outcome::Delivered { .. }) => "delivered",
            Some(Outcome::NeedsInformation { .. }) => "needs_information",
            Some(Outcome::GateFailed(_)) => "gate_failed",
            Some(Outcome::BudgetExceeded(_)) => "budget_exceeded",
            Some(Outcome::JobFailed { .. }) => "job_failed",
            Some(Outcome::InvalidAgentOutput { .. }) => "invalid_agent_output",
        }
    }

    /// The summary as one JSON object.
    pub fn to_json(&self) -> Value {
        let mut out = Object::new();
        out.insert("format", 1u64);
        out.insert("kind", "debug");
        out.insert("run", self.run.as_str());
        out.insert("dry_run", self.dry_run);
        out.insert("held", self.held());
        out.insert("outcome", self.outcome_json());
        out.insert(
            "forge",
            Value::Array(
                self.forge
                    .iter()
                    .map(|f| {
                        let mut o = Object::new();
                        o.insert("call", f.call);
                        o.insert("reference", f.reference.as_str());
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        out.insert(
            "failure",
            self.failure.as_ref().map_or(Value::Null, |f| {
                let mut o = Object::new();
                o.insert("stage", f.stage);
                o.insert("origin", f.origin.as_str());
                o.insert("detail", f.detail.as_str());
                Value::Object(o)
            }),
        );
        out.insert("cleanup", strings(&self.cleanup));
        out.insert("repository", self.repository.as_str());
        out.insert("base", self.base.as_str());
        out.insert("replica_commit", self.replica_commit.as_str());
        out.insert(
            "previous",
            self.previous.as_deref().map_or(Value::Null, Value::from),
        );
        out.insert("budget", budget(self.budget));
        out.insert("spent", self.spent.map_or(Value::Null, usage));
        let mut limits = Object::new();
        limits.insert(
            "max_changed_files",
            u64::from(self.patch_limits.max_changed_files.get()),
        );
        limits.insert(
            "max_changed_lines",
            u64::from(self.patch_limits.max_changed_lines.get()),
        );
        limits.insert(
            "max_changed_bytes",
            u64::from(self.patch_limits.max_changed_bytes.get()),
        );
        out.insert("patch_limits", Value::Object(limits));
        out.insert(
            "base_check",
            self.base_check.as_ref().map_or(Value::Null, base_check),
        );
        out.insert(
            "code_checks",
            Value::Array(
                self.check_commands
                    .iter()
                    .map(|c| {
                        let mut o = Object::new();
                        o.insert("check", check_name(c.check));
                        o.insert("declared_by", origin_name(self.declared_by));
                        o.insert("after_setup", c.after_setup);
                        self.declared(c.check, &mut o);
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        out.insert("gates", self.gates_json());
        if !self.baseline_scope.is_empty() {
            out.insert(
                "baseline_scope",
                Value::Array(self.baseline_scope.iter().map(scope).collect()),
            );
        }
        let mut logs = Object::new();
        logs.insert("prepare", reference(self.egress_logs.prepare.as_ref()));
        logs.insert(
            "jobs",
            Value::Array(
                self.egress_logs
                    .jobs
                    .iter()
                    .map(|(job, log)| {
                        let mut o = Object::new();
                        o.insert("job", job.as_str());
                        o.insert("log", reference(log.as_ref()));
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        out.insert("egress_logs", Value::Object(logs));
        out.insert(
            "jobs",
            Value::Array(self.jobs.iter().map(job_record).collect()),
        );
        out.insert(
            "transcripts",
            Value::Array(
                self.transcripts
                    .iter()
                    .map(|t| {
                        let mut o = Object::new();
                        o.insert("job", variant(&format!("{:?}", t.job)));
                        o.insert("transcript", transcript(&t.transcript));
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        out.insert(
            "exemptions",
            Value::Array(
                self.exemptions
                    .iter()
                    .map(|e| {
                        let mut o = Object::new();
                        o.insert("container", e.container.as_str());
                        o.insert("image", e.image.as_str());
                        o.insert("digest", e.digest.as_str());
                        o.insert("registry", e.exemption.registry.as_str());
                        o.insert("scope", e.exemption.scope.as_str());
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        let mut layers = Object::new();
        layers.insert("before_release", disk(self.disk_before));
        layers.insert("after_release", disk(self.disk_after));
        out.insert("layer_disk", Value::Object(layers));
        Value::Object(out)
    }

    /// The `run` and `config_paths` of `check` when the configuration
    /// declares it.
    fn declared(&self, check: CodeCheck, o: &mut Object) {
        if let Some(c) = self.check_commands.iter().find(|c| c.check == check) {
            o.insert("run", strings(&c.run));
            o.insert(
                "config_paths",
                Value::Array(c.config_paths.iter().map(|p| p.as_str().into()).collect()),
            );
        }
    }

    fn outcome_json(&self) -> Value {
        let Some(outcome) = &self.outcome else {
            return Value::Null;
        };
        let mut o = Object::new();
        o.insert("kind", self.outcome_name());
        match outcome {
            Outcome::Delivered {
                pull_request,
                overrun,
            } => {
                o.insert("pull_request", pull_request.as_str());
                o.insert(
                    "overrun",
                    overrun.as_ref().map_or(Value::Null, overrun_json),
                );
            }
            Outcome::NeedsInformation { comment } => {
                o.insert("comment", comment.as_str());
            }
            Outcome::GateFailed(failure) => {
                o.insert("failure", enum_value(failure));
            }
            Outcome::BudgetExceeded(overrun) => {
                o.insert("overrun", overrun_json(overrun));
            }
            Outcome::JobFailed { awaiting, detail } => {
                o.insert("awaiting", variant(&format!("{awaiting:?}")));
                o.insert("detail", detail.as_str());
                o.insert(
                    "origin",
                    self.job_origin
                        .map_or(Value::Null, |origin| origin.as_str().into()),
                );
            }
            Outcome::InvalidAgentOutput { awaiting, problem } => {
                o.insert("awaiting", variant(&format!("{awaiting:?}")));
                o.insert("problem", enum_value(problem));
            }
        }
        Value::Object(o)
    }

    fn gates_json(&self) -> Value {
        let mut o = Object::new();
        o.insert(
            "reproduction",
            self.gates
                .reproduction
                .as_ref()
                .map_or(Value::Null, enum_value),
        );
        o.insert(
            "citations",
            self.gates.citations.as_ref().map_or(Value::Null, |c| {
                Value::Array(c.iter().map(enum_value).collect())
            }),
        );
        o.insert(
            "patch",
            self.gates.patch.as_ref().map_or(Value::Null, enum_value),
        );
        o.insert(
            "fix",
            self.gates.fix.as_ref().map_or(Value::Null, |checks| {
                let mut f = Object::new();
                f.insert("reproduction_test", enum_value(&checks.reproduction_test));
                f.insert(
                    "reproduction_test_unchanged",
                    enum_value(&checks.reproduction_test_unchanged),
                );
                f.insert(
                    "previously_green_tests",
                    enum_value(&checks.previously_green_tests),
                );
                f.insert("lint", self.code_check(CodeCheck::Lint, &checks.lint));
                f.insert(
                    "typecheck",
                    self.code_check(CodeCheck::Typecheck, &checks.typecheck),
                );
                Value::Object(f)
            }),
        );
        Value::Object(o)
    }

    /// A code check's status, and for a declared check who declared it,
    /// its command and its configuration paths (ADR-080, D9: the operator
    /// sees which checks an agent declared).
    fn code_check(&self, check: CodeCheck, status: &CodeCheckStatus) -> Value {
        let mut o = Object::new();
        o.insert("status", enum_value(status));
        if self.check_commands.iter().any(|c| c.check == check) {
            o.insert("declared_by", origin_name(self.declared_by));
            self.declared(check, &mut o);
        }
        Value::Object(o)
    }
}

/// The variant name at the start of a `Debug` text, in `snake_case`:
/// `FailedOnAssertion(..)` is `failed_on_assertion`.
pub fn variant(debug: &str) -> String {
    let name = debug
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// A domain value as its variant, or as `{kind, detail}` when the variant
/// carries data; `detail` is the value's `Debug` text.
pub fn enum_value<T: Debug>(value: &T) -> Value {
    let debug = format!("{value:?}");
    let kind = variant(&debug);
    let bare = debug
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if bare.len() == debug.len() {
        return Value::from(kind);
    }
    let mut o = Object::new();
    o.insert("kind", kind);
    o.insert("detail", debug);
    Value::Object(o)
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| s.as_str().into()).collect())
}

fn reference(r: Option<&EvidenceRef>) -> Value {
    r.map_or(Value::Null, |r| r.as_str().into())
}

fn budget(b: Budget) -> Value {
    let mut o = Object::new();
    o.insert("cost_micro_usd", b.cost_micro_usd);
    o.insert("duration_ms", b.duration_ms);
    Value::Object(o)
}

fn usage(u: Usage) -> Value {
    let mut o = Object::new();
    o.insert("cost_micro_usd", u.cost_micro_usd);
    o.insert("duration_ms", u.duration_ms);
    Value::Object(o)
}

fn overrun_json(overrun: &Overrun) -> Value {
    let mut o = Object::new();
    o.insert("dimension", variant(&format!("{:?}", overrun.dimension)));
    o.insert("spent", usage(overrun.spent));
    o.insert("budget", budget(overrun.budget));
    Value::Object(o)
}

fn base_check(check: &BaseCheck) -> Value {
    let mut o = Object::new();
    o.insert("green", check.green);
    let mut baseline = Object::new();
    baseline.insert("passed", check.baseline.passed);
    baseline.insert("failed", check.baseline.failed);
    baseline.insert("errored", check.baseline.errored);
    baseline.insert("skipped", check.baseline.skipped);
    o.insert("baseline", Value::Object(baseline));
    o.insert(
        "problems",
        Value::Array(check.problems.iter().map(enum_value).collect()),
    );
    Value::Object(o)
}

/// One declared part: its counts and what they mean for the gates' answer
/// (ADR-125, D1).
fn scope(s: &BaselineScope) -> Value {
    let mut o = Object::new();
    o.insert("suite", s.suite.as_str());
    o.insert("files", s.files);
    o.insert("of", s.of);
    o.insert(
        "note",
        format!(
            "the suite ran {} of its {} test files before and after the fix; a test outside \
             them was not compared",
            s.files, s.of
        ),
    );
    Value::Object(o)
}

fn check_name(check: CodeCheck) -> &'static str {
    match check {
        CodeCheck::Lint => "lint",
        CodeCheck::Typecheck => "typecheck",
    }
}

fn origin_name(origin: ImageOrigin) -> &'static str {
    match origin {
        ImageOrigin::Operator => "operator",
        ImageOrigin::Agent => "agent",
    }
}

fn transcript(t: &Transcript) -> Value {
    let mut o = Object::new();
    o.insert("kind", variant(&format!("{t:?}")));
    if let Transcript::Stored(r) = t {
        o.insert("reference", r.as_str());
    }
    Value::Object(o)
}

fn job_record(j: &JobRecord) -> Value {
    let mut o = Object::new();
    o.insert("job", variant(&format!("{:?}", j.job)));
    o.insert("transcript", reference(j.transcript.as_ref()));
    o.insert("playbook_id", j.playbook_id.as_str());
    o.insert("playbook_version", j.playbook_version.as_str());
    o.insert("status", j.status.as_str());
    o.insert("charged_micro_usd", j.charged_micro_usd);
    o.insert("cost_known", j.cost_known);
    o.insert("num_turns", j.num_turns.map_or(Value::Null, Value::from));
    Value::Object(o)
}

fn disk(d: Option<LayerDisk>) -> Value {
    match d {
        None => Value::Null,
        Some(d) => {
            let mut o = Object::new();
            o.insert("budget", d.budget);
            o.insert("kept", d.kept);
            o.insert("sealing", d.sealing);
            o.insert("removing", d.removing);
            Value::Object(o)
        }
    }
}

/// The log line of a summary's stored reference, and the line on standard
/// output: whether it held, the run, the outcome, each reference the
/// forge returned (`pull_request <ref>`, `questions <ref>`), the summary's
/// reference and the root of the store it resolves in, the forge's
/// references and the root escaped as the log escapes paths, so every
/// reference the summary names resolves in a store the line names and a
/// pull request that exists is named even when the summary is lost.
pub fn report(
    log: &Log,
    summary: &DebugSummary,
    stored: Option<&EvidenceRef>,
    store_root: &Path,
) -> String {
    use std::os::unix::ffi::OsStrExt;
    let root_text = log::escaped(store_root.as_os_str().as_bytes());
    // A summary not stored is a failed run (ADR-114, D9): the line says
    // what the exit code says.
    let ok = summary.held() && stored.is_some();
    let fields = [
        ("run", summary.run.as_str().into()),
        ("held", ok.into()),
        ("outcome", summary.outcome_name().into()),
        ("summary", reference(stored)),
        ("store", root_text.as_str().into()),
    ];
    log.event(Level::Info, "debug.summary", fields);
    let forge: String = summary
        .forge
        .iter()
        .map(|f| {
            format!(
                " {} {}",
                f.call,
                log::escaped(f.reference.as_str().as_bytes())
            )
        })
        .collect();
    format!(
        "{}: run {} outcome {}{forge} summary {} store {}",
        if ok { "ok" } else { "failed" },
        summary.run,
        summary.outcome_name(),
        stored.map_or("not stored", EvidenceRef::as_str),
        root_text
    )
}
