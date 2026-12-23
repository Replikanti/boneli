//! The rules of the contamination probe by hand (#360 part 2, ADR-115),
//! whose entries `bench::probe_cases` and `bench::probe_live` are
//! ignored and in no workflow: the inputs, the lines, the private report,
//! the egress rule and the live probe's synthetic case, which need no
//! host and run in every `cargo test`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::DirBuilderExt;
use std::time::{Duration, UNIX_EPOCH};

use boneli_app::{Cases, ProbeCases, ProbeFailure, ProbeOutcome, ProbeRun, ProbeSkip};
use boneli_domain::{CaseId, Date, GuessPathProblem, GuessRefusal, Transcript};
use boneli_memory::{MemoryContaminationAgent, Response};

use super::probe::{
    JOB_CAP_VAR, LIVE_CASE_ID, LIVE_MODEL_VAR, LIVE_VARIABLES, MODEL_VAR, ProbeRule, SET_CAP_VAR,
    egress_lines, egress_problems, entry_seconds, live_playbook, missing_live_variables, model_var,
    outcome_text, probe_date, probe_lines, probe_settings, report_lines, write_live_case,
    write_private,
};
use crate::API_HOST;
use crate::support::Scratch;

const MODEL: &str = "claude-haiku-4-5-20251001";

fn getter(vars: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    move |name: &str| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }
}

/// The three probe settings, with `var` set to `value` or, for `None`,
/// removed.
fn settings_with(
    var: &'static str,
    value: Option<OsString>,
) -> Result<super::probe::ProbeSettings, super::probe::ProbeInputError> {
    let mut vars = vec![
        (MODEL_VAR, OsString::from(MODEL)),
        (JOB_CAP_VAR, OsString::from("50000")),
        (SET_CAP_VAR, OsString::from("500000")),
    ];
    vars.retain(|(v, _)| *v != var);
    if let Some(value) = value {
        vars.push((var, value));
    }
    probe_settings(&getter(vars))
}

#[test]
fn settings_read_the_model_and_the_caps() {
    let s = settings_with(MODEL_VAR, Some(OsString::from(MODEL))).expect("accepted");
    assert_eq!(s.model, MODEL);
    assert_eq!(
        (s.job_cap_micro_usd, s.set_cap_micro_usd),
        (50_000, 500_000)
    );
    // A job cap equal to the set cap passes; the largest u64 does.
    let s = settings_with(JOB_CAP_VAR, Some(OsString::from("500000"))).expect("equal caps");
    assert_eq!(s.job_cap_micro_usd, s.set_cap_micro_usd);
    let vars = vec![
        (MODEL_VAR, OsString::from(MODEL)),
        (JOB_CAP_VAR, OsString::from("18446744073709551615")),
        (SET_CAP_VAR, OsString::from("18446744073709551615")),
    ];
    assert!(probe_settings(&getter(vars)).is_ok());
}

#[test]
fn each_setting_names_its_variable_never_its_value() {
    let long = "m".repeat(129);
    let cases: Vec<(&'static str, Option<OsString>, ProbeRule)> = vec![
        (MODEL_VAR, None, ProbeRule::Unset),
        (MODEL_VAR, Some(OsString::new()), ProbeRule::Unset),
        (
            MODEL_VAR,
            Some(OsString::from("-model")),
            ProbeRule::NotModel,
        ),
        (
            MODEL_VAR,
            Some(OsString::from("a model")),
            ProbeRule::NotModel,
        ),
        (
            MODEL_VAR,
            Some(OsString::from("model\n")),
            ProbeRule::NotModel,
        ),
        (
            MODEL_VAR,
            Some(OsString::from(long.as_str())),
            ProbeRule::NotModel,
        ),
        (
            MODEL_VAR,
            Some(OsString::from_vec(b"model-\xff".to_vec())),
            ProbeRule::NotModel,
        ),
        (JOB_CAP_VAR, None, ProbeRule::Unset),
        (JOB_CAP_VAR, Some(OsString::from("0")), ProbeRule::Zero),
        (JOB_CAP_VAR, Some(OsString::from("000")), ProbeRule::Zero),
        (
            JOB_CAP_VAR,
            Some(OsString::from("+5")),
            ProbeRule::NotInteger,
        ),
        (
            JOB_CAP_VAR,
            Some(OsString::from(" 5")),
            ProbeRule::NotInteger,
        ),
        (
            JOB_CAP_VAR,
            Some(OsString::from("1.5")),
            ProbeRule::NotInteger,
        ),
        (
            JOB_CAP_VAR,
            Some(OsString::from("-1")),
            ProbeRule::NotInteger,
        ),
        (
            JOB_CAP_VAR,
            Some(OsString::from("18446744073709551616")),
            ProbeRule::NotInteger,
        ),
        (
            JOB_CAP_VAR,
            Some(OsString::from("500001")),
            ProbeRule::JobOverSet,
        ),
        (SET_CAP_VAR, Some(OsString::from("")), ProbeRule::Unset),
        (SET_CAP_VAR, Some(OsString::from("0")), ProbeRule::Zero),
        (
            SET_CAP_VAR,
            Some(OsString::from("49999")),
            ProbeRule::JobOverSet,
        ),
    ];
    for (var, value, rule) in cases {
        let e = settings_with(var, value.clone()).expect_err("refused");
        // A set cap below the job cap is the job cap's rule.
        let named = if rule == ProbeRule::JobOverSet {
            JOB_CAP_VAR
        } else {
            var
        };
        assert_eq!((e.var, &e.rule), (named, &rule), "{var} {value:?}");
        let shown = format!("{e} {e:?}");
        assert!(shown.starts_with(named), "{shown}");
        if let Some(value) = value.and_then(|v| v.into_string().ok())
            && value.len() > 2
        {
            assert!(!shown.contains(&value), "{var}: the value is shown");
        }
    }
    // 128 bytes is the bound a record's model holds.
    let longest = "m".repeat(128);
    assert!(settings_with(MODEL_VAR, Some(OsString::from(longest.as_str()))).is_ok());
}

#[test]
fn the_model_is_checked_before_the_caps() {
    let get = getter(vec![
        (MODEL_VAR, OsString::from("-x")),
        (JOB_CAP_VAR, OsString::from("0")),
    ]);
    assert_eq!(probe_settings(&get).expect_err("refused").var, MODEL_VAR);
    let get = getter(vec![(LIVE_MODEL_VAR, OsString::from(MODEL))]);
    assert_eq!(model_var(&get, LIVE_MODEL_VAR).expect("a model"), MODEL);
}

#[test]
fn the_live_probe_names_every_missing_variable() {
    let none = getter(Vec::new());
    let all: Vec<&str> = LIVE_VARIABLES.iter().map(|(n, _)| *n).collect();
    assert_eq!(missing_live_variables(&none), all);
    let set: Vec<(&'static str, OsString)> = LIVE_VARIABLES
        .iter()
        .map(|(n, _)| (*n, OsString::from("x")))
        .collect();
    assert!(missing_live_variables(&getter(set)).is_empty());
}

#[test]
fn the_date_is_the_runs_utc_day() {
    let day = |secs: u64| probe_date(UNIX_EPOCH + Duration::from_secs(secs));
    assert_eq!(day(0), Date::parse("1970-01-01").expect("a date"));
    assert_eq!(day(86_399), Date::parse("1970-01-01").expect("a date"));
    assert_eq!(day(86_400), Date::parse("1970-01-02").expect("a date"));
    // 2026-12-23T00:00:00Z and the second before it.
    assert_eq!(
        day(1_797_984_000),
        Date::parse("2026-12-23").expect("a date")
    );
    assert_eq!(
        day(1_797_983_999),
        Date::parse("2026-12-22").expect("a date")
    );
    // 2028-02-29, a leap day.
    assert_eq!(
        day(1_835_395_200),
        Date::parse("2028-02-29").expect("a date")
    );
}

#[test]
fn outcomes_print_enums_and_numbers_only() {
    let texts = [
        (ProbeOutcome::Probed { hit: true }, "hit"),
        (ProbeOutcome::Probed { hit: false }, "miss"),
        (
            ProbeOutcome::Unwritten {
                hit: true,
                why: ProbeSkip::AlreadyProbed,
            },
            "unwritten-hit (already-probed)",
        ),
        (
            ProbeOutcome::Unwritten {
                hit: false,
                why: ProbeSkip::Stale,
            },
            "unwritten-miss (stale)",
        ),
        (ProbeOutcome::Failed(ProbeFailure::Job), "failed-job"),
        (
            ProbeOutcome::Failed(ProbeFailure::Refused(GuessRefusal::NoPaths)),
            "refused (no paths)",
        ),
        (
            ProbeOutcome::Failed(ProbeFailure::Refused(GuessRefusal::TooMany { count: 7 })),
            "refused (7 paths)",
        ),
        // The index alone, never the problem's name (QA mutant I6 of #360
        // part 2).
        (
            ProbeOutcome::Failed(ProbeFailure::Refused(GuessRefusal::Path {
                index: 2,
                problem: GuessPathProblem::TooLong,
            })),
            "refused (path 2)",
        ),
        (
            ProbeOutcome::Skipped(ProbeSkip::NotBuilt),
            "skipped (not-built)",
        ),
        (
            ProbeOutcome::Skipped(ProbeSkip::OverBudget),
            "skipped (over-budget)",
        ),
    ];
    for (outcome, text) in texts {
        assert_eq!(outcome_text(&outcome), text);
    }
}

/// A transcript the by-hand probe keeps is a new file of mode 0600,
/// whatever the umask allows (QA mutant I9 of #360 part 2).
#[test]
fn a_kept_transcript_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::private("probe-inputs-private");
    let path = scratch.path("probe-1.case-1.transcript");
    write_private(&path, b"a transcript\n");
    let meta = fs::metadata(&path).expect("the file");
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(fs::read(&path).expect("read"), b"a transcript\n");
}

#[test]
fn call_times_go_to_the_cases_that_had_a_call() {
    let cases = Scratch::private("probe-inputs-times");
    let dir = cases.path("cases");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("mkdir");
    let set = write_live_case(&dir);
    let agent = MemoryContaminationAgent::new(MODEL, vec![]);
    let report = ProbeCases {
        cases: &set,
        agent: &agent,
    }
    .run(&run(1, 1))
    .expect("runs");
    // The used-up script fails the job: one call, the first time.
    assert_eq!(
        report.entries()[0].outcome,
        ProbeOutcome::Failed(ProbeFailure::Job)
    );
    assert_eq!(entry_seconds(report.entries(), &[2.5, 9.0]), [2.5]);
    assert_eq!(entry_seconds(report.entries(), &[]), [0.0]);
}

fn run(job: u64, set: u64) -> ProbeRun {
    ProbeRun {
        model: MODEL.to_owned(),
        probed_on: Date::parse("2026-12-23").expect("a date"),
        job_cap_micro_usd: job,
        set_cap_micro_usd: set,
        only: None,
    }
}

/// The live probe's case reads as a built, current case of set B, and a
/// probe of it writes a record that reads back with the stamp unchanged;
/// the printed lines hold no id, path or model, the private report holds
/// the id and the paths, quoted.
#[test]
fn the_live_case_probes_and_its_lines_name_nothing() {
    let root = Scratch::private("probe-inputs-live");
    let dir = root.path("cases");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("mkdir");
    let set = write_live_case(&dir);
    let id = CaseId::parse(LIVE_CASE_ID).expect("an id");
    let before = set.read(&id).expect("the case");
    assert!(before.built.is_some(), "built");
    assert!(before.probes.is_empty());
    let agent = MemoryContaminationAgent::new(
        MODEL,
        vec![Response::Answer(boneli_app::GuessReport {
            paths: vec![String::from("lib/sum.js"), String::from("lib/other\n.js")],
            cost_micro_usd: 1_234,
            transcript: Transcript::NotProduced,
        })],
    );
    let report = ProbeCases {
        cases: &set,
        agent: &agent,
    }
    .run(&run(100_000, 100_000))
    .expect("runs");
    assert_eq!(
        report.entries()[0].outcome,
        ProbeOutcome::Probed { hit: true },
        "{:?}",
        report.entries()
    );
    let after = set.read(&id).expect("the case again");
    assert_eq!(after.stamp, before.stamp);
    assert_eq!(after.probes.len(), 1);
    assert_eq!(after.probes[0].model(), MODEL);
    assert!(after.probes[0].hit());

    let lines: Vec<String> = probe_lines(&report, &[3.0])
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        lines,
        ["probe case 1 of 1: hit 3.0 s 1234 micro-USD"],
        "{lines:?}"
    );
    for line in lines.iter().chain([report.render()].iter()) {
        for value in [LIVE_CASE_ID, "lib/sum.js", "lib/other", MODEL] {
            assert!(!line.contains(value), "{line}");
        }
    }
    let private = report_lines(&report);
    assert!(
        private.contains(&format!("case 1: {LIVE_CASE_ID}")),
        "{private:?}"
    );
    assert!(
        private.contains(&String::from("case 1: path 1: \"lib/other\\n.js\"")),
        "{private:?}"
    );
    assert!(private.iter().all(|l| !l.contains('\n')), "{private:?}");

    // Probed again under the same model: no call.
    let again = MemoryContaminationAgent::new(MODEL, vec![]);
    let report = ProbeCases {
        cases: &set,
        agent: &again,
    }
    .run(&run(100_000, 100_000))
    .expect("runs");
    assert_eq!(
        report.entries()[0].outcome,
        ProbeOutcome::Skipped(ProbeSkip::AlreadyProbed)
    );
    assert!(again.requests().is_empty());
    assert_eq!(
        probe_lines(&report, &[7.0])[0].to_string(),
        "probe case 1 of 1: skipped (already-probed) 0.0 s 0 micro-USD",
        "a case with no call takes no call's time"
    );
}

#[test]
fn egress_allows_the_api_host_only() {
    let api = API_HOST.to_owned();
    assert!(egress_problems(&[api.clone(), api.clone()], &[]).is_empty());
    assert!(egress_problems(&[], &[]).is_empty());
    let other = String::from("registry.npmjs.org:443");
    assert_eq!(egress_problems(&[api.clone(), other.clone()], &[]).len(), 1);
    assert_eq!(
        egress_problems(std::slice::from_ref(&api), std::slice::from_ref(&other)).len(),
        1
    );
    assert_eq!(
        egress_lines(&[api.clone(), api.clone()], &[other]),
        [
            format!("egress {API_HOST} allowed 2"),
            String::from("egress refused 1")
        ]
    );
}

#[test]
fn the_live_playbook_passes_the_probe_jobs_rules() {
    let playbook = live_playbook();
    boneli_agent_claude_code::check_playbook(
        boneli_agent_claude_code::JobKind::GuessPaths,
        &playbook,
    )
    .expect("the placeholder playbook");
    assert_eq!(
        playbook.version,
        boneli_agent_claude_code::playbook_version(&playbook.system, &playbook.task)
    );
}
