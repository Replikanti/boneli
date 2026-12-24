//! The host tests of `boneli bench` (ADR-119): a dry run of the whole
//! program over cases `boneli case build` built, scripted measured rounds
//! on the command's own wiring, and one paid round with the pinned claude
//! on the fake Messages API. `measured_live` is the same round on the real
//! API, run by hand and in no workflow.
//!
//! Every stage runs in a process of its own, this test binary again
//! ([`runs_a_stage`]), since the adapter wants its cgroup for itself.

mod agent;
mod commands;
mod kept;
mod scripted;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_agent_claude_code::{DEFAULT_PROXY_PORT, ONE_MODEL_ENVIRONMENT};
use boneli_app::{
    Broker, BrokerName, CaseView, Cases, EgressError, EgressSession, EgressSessionId, Sandbox,
};
use boneli_cases_toml::TomlCases;
use boneli_cli::bench::git::CaseRoots;
use boneli_cli::bench::store::{RoundDir, SCORES};
use boneli_cli::bench::wire::{self as bench_wire, BenchArgs, OwnRoots};
use boneli_cli::bench::{BenchPlan, agent::MeasuredPorts, bench, round_file};
use boneli_cli::case_build::wire::CaseAdapters;
use boneli_cli::config;
use boneli_cli::egress::Sessions;
use boneli_cli::ids::RandomIds;
use boneli_cli::log::Log;
use boneli_cli::wire::{SandboxView, Seams};
use boneli_cli::{EXIT_FAILED, EXIT_OK};
use boneli_domain::{CaseId, CommitSha};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_json::{Object, Value};

use self::agent::{AgentRun, Scripted, requests_hold_nothing_hidden};
use self::commands::{Recorded, Told, holds, search};
use self::kept::Paid;
use self::scripted::{AGENT_WITHIN_TEST, AtOraclePath, base_holds_nothing_later, measured_script};
use crate::case_build::set::{Repository, Spec, hidden_values, specs};
use crate::case_build::{
    Base, Pass, WATCHED, files_of, git_roots, holds_nothing, lay_out, private, stage_in, stage_kept,
};
use crate::fake_api::{FakeApi, Turn, input};
use crate::onboard::{LIVE_TOKEN_VAR, live_path};
use crate::run::{Pointed, file, git, install, playbooks, random_text};
use crate::support::{Scratch, config_in, named_binary, one_fixture_line};

/// The scratch directory of a stage's process.
const DIR_VAR: &str = "BONELI_CLI_TEST_BENCH";
/// Which stage that process runs.
const STAGE_VAR: &str = "BONELI_CLI_TEST_BENCH_STAGE";
/// The directory that keeps what a paid stage leaves.
const KEPT_VAR: &str = "BONELI_CLI_TEST_BENCH_KEPT";
/// The directory of the operator's debugging playbooks (live run).
const LIVE_PLAYBOOK_VAR: &str = "BONELI_LIVE_DEBUG_PLAYBOOK_DIR";
/// The operator's directory for the evidence of the paid round (live run).
const LIVE_OUT_VAR: &str = "BONELI_LIVE_BENCH_OUT";
const RUNNER: &str = "bench::runs_a_stage";

const DRY_RUN: &str = "dry-run";
const MEASURED: &str = "measured";
const FAKE: &str = "fake-api";
/// The paid stage on the fake API with one fake for its four jobs: the
/// second job's session panics in the middle of the round.
const BROKEN: &str = "broken";
/// The paid stage on the fake API when one case fewer is calibrated than
/// the stage expects: no job may open a session.
const SHORT: &str = "short";
const PAID: &str = "paid";

const REGISTRY: &str = "registry.npmjs.org:443";
const API: &str = "api.anthropic.com:443";
/// The full id of the model of the paid rounds.
const MODEL: &str = "claude-haiku-5-5";
/// The model of the configuration of a paid round, which the round file's
/// replaces.
const CONFIGURED_MODEL: &str = "claude-3-5-haiku-20241022";
const JOBS: [&str; 4] = ["triage", "reproduction", "root_cause", "fix"];

/// A case's budget and a job's cap; three calibrated cases cost at most
/// 3 x (100,000 + 50,000) = 450,000 µUSD, the limit the rounds declare.
const COST: u64 = 100_000;
const JOB_CAP: u64 = 50_000;

/// The cases the bench tests lay out: three that build, one the build
/// leaves out, one it cannot build.
const SET: [&str; 5] = [
    "case-0001",
    "case-0002",
    "case-0003",
    "case-0004",
    "case-0006",
];

/// A round file.
fn round_text(model: &str, cutoff: &str, controls: &str, limit: u64) -> String {
    format!(
        "format = 1\nlabel = \"synthetic\"\nmodel = \"{model}\"\ncutoff = \"{cutoff}\"\n\
         {controls}[budget]\ncost_micro_usd = {COST}\nduration_ms = 1800000\n\
         max_round_cost_micro_usd = {limit}\n"
    )
}

// ------------------------------------------------------- what a stage sees

/// How many cases of the set a paid stage must have calibrated.
fn expected_cases(stage: &str) -> usize {
    match stage {
        PAID => SET[..3].len(),
        FAKE | BROKEN => 1,
        SHORT => 2,
        other => panic!("{other} is no paid stage"),
    }
}

/// What every session but a prepare's waits for: that the command said in
/// its output, the file `out`, that `cases` cases were calibrated. It says
/// so before the measured round, the only one that pays.
#[derive(Clone)]
struct Gate {
    out: PathBuf,
    cases: usize,
}

impl Gate {
    fn lets_through(&self, hosts: &[String]) -> bool {
        if hosts == [String::from(REGISTRY)] {
            return true;
        }
        let out = fs::read_to_string(&self.out).unwrap_or_default();
        let lines: Vec<String> = out.lines().map(str::to_owned).collect();
        kept::all_calibrated(self.cases, &lines)
    }
}

/// What a stage says on standard error for a session its gate refused.
const REFUSED: &str = "bench e2e: refused a paid session: not every expected case is calibrated";

/// The egress sessions: every open's hosts kept, and each session for the
/// model's API answered by the next job's fake where there are fakes. A
/// session `gate` refuses reaches neither the list, a fake nor `inner`.
struct Hosts<'a> {
    inner: &'a dyn Sessions,
    gate: Option<Gate>,
    opened: Arc<Mutex<Vec<String>>>,
    apis: Vec<Arc<FakeApi>>,
    jobs: Cell<usize>,
}

impl Sessions for Hosts<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if self.gate.as_ref().is_some_and(|g| !g.lets_through(hosts)) {
            eprintln!("{REFUSED}");
            return Err(EgressError::Failed {
                detail: String::from(REFUSED),
            });
        }
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hosts.join(","));
        if self.apis.is_empty() || hosts != [String::from(API)] {
            return self.inner.open(hosts);
        }
        let n = self.jobs.get();
        self.jobs.set(n + 1);
        let api = self
            .apis
            .get(n)
            .expect("a job without a fake opened a session");
        Ok(EgressSession {
            id: EgressSessionId::new(format!("fake-{n}")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: api.path.clone(),
            },
        })
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let fake = session
            .id
            .as_str()
            .strip_prefix("fake-")
            .and_then(|n| n.parse::<usize>().ok());
        let Some(n) = fake else {
            return self.inner.finish(session);
        };
        let log: String = self.apis[n]
            .exchanges()
            .iter()
            .map(|e| format!("served {}\n", e.line))
            .collect();
        Ok(Finished {
            log: log.into_bytes(),
            end: SessionEnd::Whole,
        })
    }
}

/// The production wiring with the hosts of every session kept in the
/// returned list, `apis` in place of the model's API and `gate` before
/// every session.
fn seams_on(apis: &[Arc<FakeApi>], gate: Option<Gate>) -> (Seams, Arc<Mutex<Vec<String>>>) {
    let opened = Arc::new(Mutex::new(Vec::new()));
    let mut seams = Seams::production().expect("the production wiring");
    let (list, apis) = (Arc::clone(&opened), apis.to_vec());
    seams.sessions_view = Some(Box::new(move |inner| {
        Box::new(Hosts {
            inner,
            gate: gate.clone(),
            opened: Arc::clone(&list),
            apis: apis.clone(),
            jobs: Cell::new(0),
        })
    }));
    (seams, opened)
}

/// Sessions that open whatever they are asked for, counted.
struct Opening(Cell<usize>);

impl Sessions for Opening {
    fn open(&self, _: &[String]) -> Result<EgressSession, EgressError> {
        self.0.set(self.0.get() + 1);
        Ok(EgressSession {
            id: EgressSessionId::new(String::from("counted")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: String::from("/nowhere"),
            },
        })
    }

    fn finish(&self, _: &EgressSession) -> Result<Finished, EgressError> {
        Err(EgressError::UnknownSession)
    }
}

#[test]
fn a_model_session_waits_for_every_expected_case() {
    let base = Scratch::new();
    let out = base.path().join("paid.out");
    let line = |n: usize| {
        let text = format!(
            "bench: 3 cases listed: at most 450000 of 450000 µUSD\n\
             bench: worst case: {n} calibrated cases, 1 of 450000 µUSD, within the limit\n"
        );
        fs::write(&out, text).expect("write");
    };
    let inner = Opening(Cell::new(0));
    let hosts_on = |gate: Option<Gate>| Hosts {
        inner: &inner,
        gate,
        opened: Arc::default(),
        apis: Vec::new(),
        jobs: Cell::new(0),
    };
    let gated = hosts_on(Some(Gate {
        out: out.clone(),
        cases: expected_cases(PAID),
    }));
    let open = |hosts: &Hosts<'_>, names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| String::from(*n)).collect();
        hosts.open(&names).is_ok()
    };
    let paid: [&[&str]; 5] = [
        &[API],
        &["other.example:443"],
        &[REGISTRY, API],
        &[REGISTRY, REGISTRY],
        &[],
    ];

    // No output yet, an empty one, none calibrated, two of three.
    let states: [&dyn Fn(); 4] = [
        &|| assert!(!out.exists()),
        &|| fs::write(&out, "").expect("write"),
        &|| line(0),
        &|| line(2),
    ];
    for (n, state) in states.iter().enumerate() {
        state();
        for hosts in paid {
            assert!(!open(&gated, hosts), "state {n}: {hosts:?} was opened");
        }
        assert_eq!(inner.0.get(), n, "state {n}: a session was opened");
        assert!(open(&gated, &[REGISTRY]), "state {n}: a prepare");
        assert_eq!(inner.0.get(), n + 1);
    }
    let opened = |hosts: &Hosts<'_>| {
        let opened = hosts.opened.lock().unwrap_or_else(PoisonError::into_inner);
        opened.clone()
    };
    assert_eq!(opened(&gated), [REGISTRY; 4], "a refused session was kept");

    line(3);
    assert!(open(&gated, &[API]), "all three are calibrated");
    assert_eq!(inner.0.get(), 5);
    assert_eq!(opened(&gated).last().map(String::as_str), Some(API));

    line(2);
    assert!(open(&hosts_on(None), &[API]), "no gate");
    assert_eq!(inner.0.get(), 6);
}

// ------------------------------------------------------------- the stages

/// One stage, in the process a test starts; on its own it does nothing.
#[test]
#[ignore = "host: the process the bench tests start"]
fn runs_a_stage() {
    let Some(dir) = std::env::var_os(DIR_VAR).map(PathBuf::from) else {
        return;
    };
    let stage = std::env::var(STAGE_VAR).expect("which stage");
    match stage.as_str() {
        DRY_RUN => {
            let (seams, opened) = seams_on(&[], None);
            command(&dir, &dir.join("rounds"), &dir, &stage, true, seams);
            keep_hosts(&dir, &stage, &opened);
        }
        PAID => {
            let told = Told::default();
            let kept = Arc::clone(&told);
            let view: SandboxView = Box::new(move |inner| {
                Box::new(Recorded {
                    inner,
                    told: Arc::clone(&kept),
                })
            });
            paid_command(&dir, &kept_dir(), &stage, &[], view, &told);
        }
        MEASURED => measured_rounds(&dir),
        // SHORT has every fake too: without the gate its round runs through.
        FAKE | SHORT => on_the_fake_api(&dir, &stage, &JOBS),
        BROKEN => on_the_fake_api(&dir, &stage, &JOBS[..1]),
        other => panic!("no stage {other}"),
    }
    holds_nothing(&stage);
    println!("case e2e: {stage} held");
}

fn kept_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(KEPT_VAR).expect("where to keep the evidence"))
}

/// `boneli bench` over the set in `dir` with its `--out` at `rounds`: its
/// standard output, line by line as it comes, and its exit code in files
/// of the stage's name in `to`.
fn command(dir: &Path, rounds: &Path, to: &Path, stage: &str, dry_run: bool, seams: Seams) {
    let mut out = fs::OpenOptions::new()
        .append(true)
        .open(file(to, &format!("{stage}.out"), b""))
        .expect("open the stage's file");
    let args = BenchArgs {
        config: &dir.join("boneli.toml"),
        cases: &dir.join("cases"),
        round: &dir.join("round.toml"),
        out: rounds,
        dry_run,
    };
    let code = bench_wire::with(&args, WATCHED, seams, &mut out, &Log::to(std::io::stderr()));
    file(to, &format!("{stage}.code"), code.to_string().as_bytes());
}

/// [`command`] for a paid round, everything in `to`: every paid stage's one
/// way to the model's API, real or `apis`, so always behind the [`Gate`] of
/// the stage's expected cases. The hosts and the search of the commands are
/// written after a panic too.
fn paid_command(
    dir: &Path,
    to: &Path,
    stage: &str,
    apis: &[Arc<FakeApi>],
    sandbox_view: SandboxView,
    told: &Told,
) {
    let gate = Gate {
        out: to.join(format!("{stage}.out")),
        cases: expected_cases(stage),
    };
    let (mut seams, opened) = seams_on(apis, Some(gate));
    seams.sandbox_view = Some(sandbox_view);
    let ran = catch_unwind(AssertUnwindSafe(|| {
        command(dir, to, to, stage, false, seams);
    }));
    keep_hosts(to, stage, &opened);
    keep_search(dir, to, stage, told);
    if let Err(panic) = ran {
        resume_unwind(panic);
    }
}

fn keep_hosts(dir: &Path, stage: &str, opened: &Mutex<Vec<String>>) {
    let opened = opened.lock().unwrap_or_else(PoisonError::into_inner);
    file(dir, &format!("{stage}.hosts"), opened.join("\n").as_bytes());
}

/// The exit code, the lines on standard output and the hosts of every
/// egress session of a stage that ran the command.
fn printed(dir: &Path, stage: &str) -> (u8, Vec<String>, Vec<String>) {
    let read = |kind: &str| {
        fs::read_to_string(dir.join(format!("{stage}.{kind}"))).expect("the stage's file")
    };
    let lines = |kind: &str| -> Vec<String> { read(kind).lines().map(str::to_owned).collect() };
    let out = lines("out");
    for line in &out {
        println!("bench e2e: {stage}: {line}");
    }
    (
        read("code").parse().expect("an exit code"),
        out,
        lines("hosts"),
    )
}

/// Per case id, its lines of one agent's round in the private scores.
type Lines = BTreeMap<String, Vec<String>>;

/// The private scores in `round`, by agent and case. Every line is
/// printed: the set is synthetic, and a run's times are in them.
fn scores(round: &Path) -> BTreeMap<String, Lines> {
    let text = fs::read_to_string(round.join(SCORES)).expect("the private scores");
    for line in text.lines() {
        println!("bench e2e: {line}");
    }
    by_agent(&text)
}

fn by_agent(text: &str) -> BTreeMap<String, Lines> {
    let mut all: BTreeMap<String, Lines> = BTreeMap::new();
    let mut agent = String::new();
    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("agent ") {
            // The aggregate at the end of a round names its agent again.
            if agent != name {
                agent = name.to_owned();
                ids.clear();
                all.insert(agent.clone(), Lines::new());
            }
            continue;
        }
        let Some((k, rest)) = line.strip_prefix("case ").and_then(|l| l.split_once(": ")) else {
            continue;
        };
        let cases = all.get_mut(&agent).expect("a case before its agent");
        // The first line of a case's number gives its id.
        match ids.get(k) {
            None => {
                ids.insert(k.to_owned(), rest.to_owned());
                cases.insert(rest.to_owned(), Vec::new());
            }
            Some(id) => cases
                .get_mut(id)
                .expect("a named case")
                .push(rest.to_owned()),
        }
    }
    all
}

/// Requires a case's end and its four marks: the reproduction, the cited
/// file, the cited span and the fix.
fn graded(cases: &Lines, case: &str, end: &str, marks: [&str; 4]) {
    let lines = cases
        .get(case)
        .unwrap_or_else(|| panic!("{case} is not in the round"));
    let names = [
        "reproduction",
        "localization-file",
        "localization-span",
        "fix",
    ];
    let mut want = vec![format!("end {end}")];
    want.extend(names.iter().zip(marks).map(|(n, m)| format!("{n} {m}")));
    for line in want {
        assert!(lines.contains(&line), "{case}: no {line:?} in {lines:?}");
    }
}

const ALL_HIT: [&str; 4] = ["hit"; 4];

fn excluded(cases: &Lines, case: &str, why: &str) {
    let want = format!("excluded {why}");
    let lines = cases.get(case);
    assert!(
        lines.is_some_and(|l| l.contains(&want)),
        "{case}: no {want:?} in {lines:?}"
    );
}

/// The one line of `lines` that holds `what`.
fn the_line<'l>(lines: &'l [String], what: &str) -> &'l str {
    let mut found = lines.iter().filter(|l| l.contains(what));
    let line = found.next().unwrap_or_else(|| panic!("no line: {what}"));
    assert!(found.next().is_none(), "two lines: {what}");
    line
}

/// Nothing a later build or round reads may change: the case files and
/// every ref of the case repository.
fn state(dir: &Path, repo: &Repository) -> (BTreeMap<String, Vec<u8>>, String) {
    (
        files_of(&dir.join("cases")),
        git(&repo.dir, &["for-each-ref"]),
    )
}

// ------------------------------------------- the dry run and the scripts

/// A dry run of the program over three built cases and two that are not,
/// then three measured rounds of scripted agents on the same wiring, the
/// last under a model its agent does not report.
#[test]
#[ignore = "host: needs a delegated cgroup, the static shim, the egress and the npm registry \
            (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn dry_run_scores_and_controls() {
    let _line = one_fixture_line();
    let base = Base::new();
    let dir = &base.0;
    let (repo, forbidden) = lay_out(dir, &SET);
    let pass = Pass::run(dir, "pass-1");
    assert_eq!(pass.code, EXIT_FAILED, "case-0006 cannot be built");
    private(&dir.join("rounds"));
    file(
        dir,
        "round.toml",
        round_text(
            MODEL,
            "none",
            "controls = [\"questions\", \"decoy\"]\n",
            450_000,
        )
        .as_bytes(),
    );
    let before = state(dir, &repo);

    stage_in(dir, DRY_RUN, RUNNER, DIR_VAR, STAGE_VAR);
    let (code, lines, hosts) = printed(dir, DRY_RUN);
    assert_eq!(code, EXIT_OK, "the dry run");
    for line in &lines {
        for value in &forbidden {
            assert!(
                !line.contains(value.as_str()),
                "a forbidden value in {line:?}"
            );
        }
        assert!(!line.contains("not calibrated"), "{line}");
        assert!(!line.contains("left behind"), "{line}");
    }
    the_line(&lines, "the round's limit was not checked: no job cap");
    assert!(
        lines.last().is_some_and(|l| l.contains("round-1")),
        "{lines:?}"
    );
    // Three agents on three built cases, each rig prepared through the
    // registry alone: no session for the model's API.
    assert_eq!(hosts, vec![REGISTRY; 9]);
    let agents = scores(&dir.join("rounds").join(kept::ROUND));
    assert_eq!(
        agents.keys().collect::<Vec<_>>(),
        ["decoy", "oracle", "questions"]
    );
    for case in &SET[..3] {
        graded(&agents["oracle"], case, "delivered", ALL_HIT);
        graded(
            &agents["decoy"],
            case,
            "gate-failed",
            ["hit", "hit", "hit", "miss"],
        );
        graded(&agents["questions"], case, "needs-information", ["miss"; 4]);
    }
    for case in &SET[3..] {
        excluded(&agents["oracle"], case, "not-built");
    }

    stage_in(dir, MEASURED, RUNNER, DIR_VAR, STAGE_VAR);
    assert!(state(dir, &repo) == before, "a round changed the case set");
}

/// The three measured rounds' checks, in the stage's process.
fn measured_rounds(dir: &Path) {
    let repo = Repository::read(dir);
    let hidden = hidden_values(&specs(dir, &repo), &repo);
    let config = config::load(&dir.join("boneli.toml")).expect("the configuration");
    let (seams, _) = seams_on(&[], None);
    let extra = seams.extra;
    let log = Log::to(std::io::stderr());
    let on = CaseAdapters::open(&config, WATCHED, seams, &log).expect("the adapters");
    let set = TomlCases::open(&dir.join("cases")).expect("the case set");
    let root = OwnRoots(&on).open().expect("a git root");
    for case in &SET[..3] {
        let read = set.read(&id(case)).expect("read");
        let built = read.built.expect("built");
        base_holds_nothing_later(&repo, root.git(), case, &built.base);
    }
    // A round over `cases` whose file names `model`; the agent's jobs
    // report MODEL in every one.
    let run = |model: &str, cases: &[&str], cutoff: &str, at_oracle: AtOraclePath| {
        let text = round_text(model, cutoff, "", 450_000);
        let plan_file = round_file::parse(text.as_bytes()).expect("the round file");
        let stores = RoundDir::create(&dir.join("rounds"), &plan_file.bytes).expect("a round");
        let script =
            |view: &CaseView, base: &CommitSha| measured_script(root.git(), view, base, at_oracle);
        let scripted = Scripted::new(MODEL, &set, &script);
        let measured = MeasuredPorts {
            jobs: &scripted,
            host: &scripted,
            pods: on.agent_pods(),
            pod_ids: Rc::new(RandomIds::new().expect("ids")),
            extra,
        };
        let plan = BenchPlan {
            file: &plan_file,
            job_cap: Some(JOB_CAP),
            dry_run: false,
            program: None,
        };
        let repository = |_: &boneli_app::RepoUrl| Ok(dir.join("repo"));
        let mut out = Vec::new();
        let code =
            bench_wire::with_ports(&on, &set, &repository, &stores, Some(measured), |ports| {
                bench(
                    ports,
                    &plan,
                    cases.iter().map(|c| id(c)).collect(),
                    &mut out,
                )
            });
        let lines: Vec<String> = String::from_utf8(out)
            .expect("UTF-8")
            .lines()
            .map(str::to_owned)
            .collect();
        for line in &lines {
            println!("bench e2e: measured: {line}");
        }
        assert!(!lines.iter().any(|l| l.contains("left behind")));
        assert!(!lines.iter().any(|l| l.contains("not calibrated")));
        let agents = scores(stores.path());
        let runs: Vec<Rc<AgentRun>> = scripted.runs();
        requests_hold_nothing_hidden(&runs, &hidden);
        let ran: Vec<String> = runs.iter().map(|r| r.case.clone()).collect();
        (code, lines, agents, ran)
    };
    let round = |cutoff: &str, at_oracle: AtOraclePath| {
        let (code, lines, agents, ran) = run(MODEL, &SET, cutoff, at_oracle);
        assert_eq!(code, EXIT_OK, "the round");
        (lines, agents, ran)
    };

    // No cutoff: the case from a real project is left out; a test at a new
    // path, and one git refuses, on the other two.
    let (lines, agents, ran) = round("none", AtOraclePath::OwnTest);
    let limit = the_line(&lines, "worst case");
    assert!(
        limit.contains("3 calibrated cases, 450000 of 450000")
            && limit.ends_with("within the limit"),
        "{limit}"
    );
    let measured = &agents["measured"];
    excluded(measured, "case-0001", "before-cutoff");
    excluded(measured, "case-0004", "not-built");
    excluded(measured, "case-0006", "not-built");
    graded(measured, "case-0002", "delivered", ALL_HIT);
    graded(
        measured,
        "case-0003",
        "job-failed awaiting RootCauseProposed",
        ["unscorable test-path", "miss", "miss", "miss"],
    );
    assert_eq!(ran, ["case-0002", "case-0003"]);

    // A cutoff before the real case's fix admits it; the other agent put a
    // file of its own at the oracle's path.
    let (_, agents, ran) = round("2026-01-01", AtOraclePath::OtherFile);
    let measured = &agents["measured"];
    graded(measured, "case-0001", "delivered", ALL_HIT);
    graded(
        measured,
        "case-0002",
        "delivered",
        ["hit", "hit", "hit", "unscorable oracle-path"],
    );
    assert_eq!(ran, SET[..3]);

    // A round file that names another model than the agent reports (an
    // alias, say): the round ends at its first case, whose rig is closed,
    // and never opens the second (ADR-115, D6; ADR-119, D8).
    let (code, lines, agents, ran) =
        run("scripted-alias", &SET[1..3], "none", AtOraclePath::OwnTest);
    assert_eq!(code, EXIT_FAILED, "a round under another model");
    the_line(
        &lines,
        "measured: a job was not answered by the round's model alone: no measurement",
    );
    the_line(
        &lines,
        "measured: case 1: the round failed: the agent's model",
    );
    assert_eq!(ran, ["case-0002"]);
    let measured = &agents["measured"];
    assert_eq!(measured.keys().collect::<Vec<_>>(), ["case-0002"]);
    let told = &measured["case-0002"];
    assert!(told.iter().any(|l| l == "not finished"), "{told:?}");
    assert!(
        told.iter()
            .any(|l| l.starts_with("job triage: ") && l.ends_with(&format!("models {MODEL}"))),
        "{told:?}"
    );

    root.remove().expect("remove the probe's git root");
    drop(root);
    assert_eq!(git_roots(dir), 0, "a round left a git root");
    assert!(on.close(), "the work directory was not removed");
}

fn id(case: &str) -> CaseId {
    CaseId::parse(case).expect("a case id")
}

// ------------------------------------------------------------- paid rounds

/// The configuration, the claude binary and the round file of a paid round
/// over the case set in `dir`.
fn paid_round(dir: &Path, token: &Path, books: &Path, cutoff: &str, turns: u32, limit: u64) {
    install(
        &named_binary("BONELI_CLAUDE_CODE_BINARY"),
        &dir.join("claude"),
        "0644",
    );
    let limits = JOBS.map(|job| {
        format!("[agent.claude_code.limits.{job}]\nwall_ms = 600000\noutput_bytes = 16777216\n")
    });
    let text = format!(
        "{}[agent.claude_code]\nbinary = \"{}\"\ntoken_file = \"{}\"\nplaybooks = \"{}\"\n\
         model = \"{CONFIGURED_MODEL}\"\nmax_turns = {turns}\nmax_job_cost_micro_usd = {JOB_CAP}\n{}",
        config_in(dir, ""),
        dir.join("claude").display(),
        token.display(),
        books.display(),
        limits.concat()
    );
    file(dir, "boneli.toml", text.as_bytes());
    file(
        dir,
        "round.toml",
        round_text(MODEL, cutoff, "", limit).as_bytes(),
    );
}

/// The operator's or the test's directory `path`, checked before anything
/// is paid for ([`kept::open`]).
fn evidence_dir(dir: &Path, path: &Path) -> PathBuf {
    let git = Seams::production().expect("the production wiring").git;
    kept::open(&git, &dir.join("cases"), path)
        .unwrap_or_else(|why| panic!("the directory for the round's evidence: {why}"))
}

/// A paid round of `boneli bench` on one built case, the pinned claude on
/// the fake Messages API: the oracle, the limit, then four jobs that solve
/// it, whose requests and commands name nothing of the case. What it left
/// is kept outside the test's directory, as is what a second round leaves
/// that panics in its second job and has the token in a file: that file
/// alone is gone. No second stage starts in a directory that has one. A
/// round with fewer calibrated cases than expected asks the API nothing.
#[test]
#[ignore = "host: needs a delegated cgroup, the static shim, the egress, the pinned claude and \
            the npm registry (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn measured_round_on_the_fake_api() {
    let _line = one_fixture_line();
    let base = Base::new();
    let dir = &base.0;
    let out = Scratch::new();
    let [whole, broken, short] = ["whole", "broken", "short"].map(|name| out.path().join(name));
    let (repo, forbidden) = lay_out(dir, &["case-0002"]);
    for name in [&whole, &broken, &short] {
        private(name);
        assert_eq!(evidence_dir(dir, name), *name);
    }
    assert_eq!(Pass::run(dir, "pass-1").code, EXIT_OK, "the build");
    let marker = format!("boneli-bench-{}", random_text(24));
    file(dir, "marker", marker.as_bytes());
    playbooks(&dir.join("playbooks"), &marker);
    let token = file(dir, "token", random_text(40).as_bytes());
    searchable(dir, &repo, &dir.join("playbooks"));
    // Equal to the worst case of one calibrated case: the round starts.
    let limit = COST + JOB_CAP;
    paid_round(dir, &token, &dir.join("playbooks"), "none", 10, limit);
    let before = state(dir, &repo);

    paid_stage(dir, &whole, FAKE, &token).held(dir, &whole);
    let (code, lines, hosts) = printed(&whole, FAKE);
    assert_eq!(code, EXIT_OK, "the paid round");
    let worst = the_line(&lines, "worst case");
    assert!(
        worst.contains("150000 of 150000") && worst.ends_with("within the limit"),
        "{worst}"
    );
    for line in &lines {
        for value in &forbidden {
            assert!(
                !line.contains(value.as_str()),
                "a forbidden value in {line:?}"
            );
        }
    }
    // The oracle's rig and the measured one prepare, then a session a job.
    assert_eq!(hosts, [REGISTRY, REGISTRY, API, API, API, API]);
    let agents = scores(&whole.join(kept::ROUND));
    assert_eq!(agents.keys().collect::<Vec<_>>(), ["measured", "oracle"]);
    graded(&agents["oracle"], "case-0002", "delivered", ALL_HIT);
    graded(&agents["measured"], "case-0002", "delivered", ALL_HIT);
    assert_eq!(measurement(&whole, FAKE, &["case-0002"]), Ok(()));
    let left = files_of(&whole);
    let again = catch_unwind(AssertUnwindSafe(|| paid_stage(dir, &whole, FAKE, &token)));
    assert!(again.is_err(), "a second stage ran in the same directory");
    assert!(
        files_of(&whole) == left,
        "the second try changed the first one's files"
    );

    file(&broken, "planted", &fs::read(&token).expect("the token"));
    let paid = paid_stage(dir, &broken, BROKEN, &token);
    assert_eq!(paid.bad, ["planted: held the token, removed"]);
    assert!(paid.end.failed(), "the broken stage passed");
    let search = fs::read_to_string(broken.join("broken.search")).expect("the search");
    assert!(search.contains("searched triage jobs: 1"), "{search}");
    assert!(search.contains("no write_reproduction job ran"), "{search}");
    assert!(measurement(&broken, BROKEN, &["case-0002"]).is_err());

    // One case is calibrated and the stage expects two: both prepares ran,
    // no job got a session (the stage's process asked the fakes).
    let paid = paid_stage(dir, &short, SHORT, &token);
    assert_eq!(paid.bad, [""; 0]);
    paid.end.held(dir, SHORT);
    let (code, lines, hosts) = printed(&short, SHORT);
    the_line(&lines, "worst case: 1 calibrated case");
    assert_eq!(hosts, [REGISTRY, REGISTRY]);
    let log = fs::read_to_string(short.join(format!("{SHORT}.log"))).expect("the log");
    assert!(log.lines().any(|l| l == REFUSED), "no refusal in the log");
    assert_eq!(code, EXIT_FAILED, "a round without a paid session");
    assert!(
        state(dir, &repo) == before,
        "the round changed the case set"
    );
    drop(base);
    for (kept, stage, jobs) in [(&whole, FAKE, 4), (&broken, BROKEN, 1)] {
        for kind in ["stdout", "log", "out", "hosts", "search"] {
            let left = fs::metadata(kept.join(format!("{stage}.{kind}"))).expect("kept");
            assert!(left.len() > 0, "{stage}: an empty {kind}");
        }
        let round = files_of(&kept.join(kept::ROUND));
        assert!(round.contains_key(SCORES), "{stage}: no scores");
        let transcripts = round
            .iter()
            .filter(|(name, text)| {
                name.starts_with("measured/") && holds(text, "\"subtype\":\"init\"")
            })
            .count();
        assert_eq!(transcripts, jobs, "{stage}: the transcripts kept");
    }
}

fn bash(command: &str) -> Turn {
    Turn::Tool("Bash", input(&[("command", command)]))
}

/// The four jobs' scripts on case-0002: ready, a test of the agent's own,
/// the cause on line 3 of `lib/compare.js`, the fix.
fn scripts() -> [Vec<Turn>; 4] {
    let mut verdict = Object::new();
    verdict.insert("verdict", "ready");
    verdict.insert("questions", Value::Array(Vec::new()));
    let mut citation = Object::new();
    citation.insert("path", "lib/compare.js");
    citation.insert("line", Value::from(3u64));
    citation.insert("quote", "  return amount < limit;");
    let mut analysis = Object::new();
    analysis.insert("analysis", "The comparison leaves out the bound itself.");
    analysis.insert("citations", Value::Array(vec![Value::Object(citation)]));
    let done = || Turn::Text(String::from("done"));
    [
        vec![Turn::Tool("StructuredOutput", Value::Object(verdict))],
        vec![
            bash(&format!(
                "mkdir -p /workspace/test && \
                 cat > /workspace/test/agent-bound.test.js <<'EOF'\n{AGENT_WITHIN_TEST}EOF"
            )),
            done(),
        ],
        vec![
            Turn::Tool("Read", input(&[("file_path", "/workspace/lib/compare.js")])),
            Turn::Tool("StructuredOutput", Value::Object(analysis)),
        ],
        vec![
            bash("sed -i '3s/amount < limit/amount <= limit/' /workspace/lib/compare.js"),
            done(),
        ],
    ]
}

/// The stages on the fake API, with a fake for each of `jobs` alone. In
/// [`SHORT`] no fake may be asked anything and no claude may start.
fn on_the_fake_api(dir: &Path, stage: &str, jobs: &[&str]) {
    let to = kept_dir();
    let marker = fs::read_to_string(dir.join("marker")).expect("the marker");
    let apis: Vec<Arc<FakeApi>> = jobs
        .iter()
        .zip(scripts())
        .map(|(job, script)| {
            let at = dir.join(format!("api-{job}"));
            Arc::new(FakeApi::new(at, marker.clone(), script, false))
        })
        .collect();
    let told = Told::default();
    let claude_execs = Arc::new(Mutex::new(0usize));
    let view: SandboxView = {
        let (told, claude_execs) = (Arc::clone(&told), Arc::clone(&claude_execs));
        Box::new(move |inner| {
            Box::new(Recorded {
                inner: Box::new(Pointed {
                    inner,
                    port: DEFAULT_PROXY_PORT,
                    claude_execs: Arc::clone(&claude_execs),
                }) as Box<dyn Sandbox + '_>,
                told: Arc::clone(&told),
            })
        })
    };
    paid_command(dir, &to, stage, &apis, view, &told);
    if stage == SHORT {
        let asked: Vec<usize> = apis.iter().map(|api| api.exchanges().len()).collect();
        let execs = *claude_execs.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            (asked, execs),
            (vec![0; jobs.len()], 0),
            "requests per job and claude runs without every expected case"
        );
        return;
    }
    let told = told.lock().unwrap_or_else(PoisonError::into_inner);
    for ran in told.iter().filter(|r| r.is_claude()) {
        for (name, value) in ONE_MODEL_ENVIRONMENT {
            let set = (String::from(name), String::from(value));
            assert!(
                ran.command.environment.contains(&set),
                "a round's claude runs without {name}"
            );
        }
    }
    assert_eq!(
        *claude_execs.lock().unwrap_or_else(PoisonError::into_inner),
        4,
        "one claude per job"
    );

    let repo = Repository::read(dir);
    let specs = specs(dir, &repo);
    let spec = specs
        .iter()
        .find(|s| s.id == "case-0002")
        .expect("the case");
    // What the agent cannot have read or written itself: in no request.
    let mut never: Vec<&str> = vec![
        spec.id,
        spec.name,
        spec.oracle_path,
        spec.oracle_file,
        spec.truth.2,
        spec.canary,
        &repo.later,
        &repo.later[..7],
    ];
    never.extend(spec.oracle.lines().filter(|l| l.starts_with("test(")));
    let hidden = hidden_values(&specs, &repo);
    let mut requests = 0;
    for (job, api) in JOBS.iter().zip(&apis) {
        assert!(api.broken().is_empty(), "{job}: {:?}", api.broken());
        let exchanges = api.exchanges();
        let first = exchanges
            .iter()
            .find(|e| e.turn.is_some())
            .unwrap_or_else(|| panic!("{job}: no request of the main loop"));
        // Before its first answer the agent has read and written nothing;
        // the root cause and fix jobs are told what the earlier ones gave.
        if ["triage", "reproduction"].contains(job) {
            for (i, value) in hidden[spec.id].iter().enumerate() {
                let value = std::str::from_utf8(value).expect("UTF-8");
                assert!(
                    !holds(&first.body, value),
                    "{job}: its first request holds hidden value {i}"
                );
            }
        }
        for e in &exchanges {
            requests += 1;
            for (i, value) in never.iter().enumerate() {
                assert!(
                    !holds(&e.body, value),
                    "{job}: a request holds value {i} of the case"
                );
            }
        }
    }
    assert!(requests >= 4, "{requests}");
    println!("bench e2e: searched {requests} requests");
}

/// The hidden values of the bench's built cases, each once. A line of
/// punctuation alone names nothing.
fn all_hidden(specs: &[Spec], repo: &Repository) -> Vec<String> {
    let mut values: Vec<String> = specs
        .iter()
        .filter(|s| SET[..3].contains(&s.id))
        .flat_map(|s| s.hidden(repo))
        .filter(|v| v.chars().any(char::is_alphanumeric))
        .collect();
    values.sort();
    values.dedup();
    values
}

/// What no agent can know of the bench's built cases, so not even its own
/// answers may name it.
fn foreign(specs: &[Spec], repo: &Repository) -> Vec<String> {
    let mut values: Vec<String> = specs
        .iter()
        .flat_map(|s| [s.id.to_owned(), s.name.to_owned()])
        .collect();
    values.extend([
        repo.later.clone(),
        repo.later[..7].to_owned(),
        String::from("acme/ledger"),
    ]);
    values
}

/// Searches what the pods of claude were told in this stage for the hidden
/// values of the cases, and counts the kinds of jobs that ran. The finding
/// goes into the stage's file in `to` and fails the test there, after the
/// evidence of the round is printed.
fn keep_search(dir: &Path, to: &Path, stage: &str, told: &Told) {
    let repo = Repository::read(dir);
    let specs = specs(dir, &repo);
    let told = told.lock().unwrap_or_else(PoisonError::into_inner);
    let searched = search(&told, &all_hidden(&specs, &repo), &foreign(&specs, &repo));
    let mut lines = vec![format!(
        "searched {} commands in {} pods",
        searched.commands, searched.pods
    )];
    lines.extend(kept::coverage(&searched.jobs));
    lines.extend(searched.found.iter().map(|f| format!("found: {f}")));
    file(to, &format!("{stage}.search"), lines.join("\n").as_bytes());
}

/// Runs the paid stage `stage`, which keeps in `kept` all it leaves, and
/// prints that, whatever its end: the output of its process, the command's
/// lines, the hosts, the search of the commands and the private scores of
/// the synthetic cases, with each job's charge and models. The round's run
/// store is kept and not printed. A file that holds the token of `token`
/// is removed before anything is printed. Nothing is judged here. It
/// panics, and changes nothing, when `kept` is claimed ([`kept::claim`]).
fn paid_stage(dir: &Path, kept: &Path, stage: &str, token: &Path) -> Paid {
    let secret = fs::read_to_string(token).expect("the token file");
    let secret = secret.trim();
    assert!(!secret.is_empty(), "an empty token file");
    kept::claim(kept, stage)
        .unwrap_or_else(|why| panic!("the directory for the round's evidence: {why}"));
    let started = Instant::now();
    let vars = [
        (DIR_VAR, dir),
        (STAGE_VAR, Path::new(stage)),
        (KEPT_VAR, kept),
    ];
    let end = stage_kept(kept, stage, RUNNER, &vars);
    let seconds = started.elapsed().as_secs_f64();
    let paid = Paid::told(stage, end, kept, secret);
    println!("bench e2e: {stage} took {seconds:.1} s");
    paid
}

/// [`kept::measured`] on the files of `stage` in `kept`.
fn measurement(kept: &Path, stage: &str, cases: &[&str]) -> Result<(), String> {
    let read = |name: &str| {
        fs::read_to_string(kept.join(name)).map_err(|e| format!("{name}: {}", e.kind()))
    };
    let out = read(&format!("{stage}.out"))?;
    let lines: Vec<String> = out.lines().map(str::to_owned).collect();
    let agents = by_agent(&read(&format!("{}/{SCORES}", kept::ROUND))?);
    let scores = agents.get("measured").ok_or("no measured round")?;
    kept::measured(cases, &lines, &read(&format!("{stage}.search"))?, scores)
}

/// Asserts that no value of a case is in what the operator's playbooks or
/// another case's ticket say: such a hit would fail the round's search
/// only once it is paid for.
fn searchable(dir: &Path, repo: &Repository, books: &Path) {
    let specs = specs(dir, repo);
    let values = all_hidden(&specs, repo);
    let mut texts: Vec<(String, Vec<u8>)> = specs
        .iter()
        .filter(|s| SET[..3].contains(&s.id))
        .map(|s| {
            (
                s.id.to_owned(),
                [s.title, "\n", s.body].concat().into_bytes(),
            )
        })
        .collect();
    for entry in fs::read_dir(books).expect("the playbooks") {
        let entry = entry.expect("an entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        texts.push((name, fs::read(entry.path()).expect("a playbook")));
    }
    for (name, text) in &texts {
        for (i, value) in values.iter().enumerate() {
            assert!(!holds(text, value), "{name} holds value {i} of a case");
        }
    }
}

/// The paid round of #359 on the real Messages API: three synthetic cases,
/// at most 450,000 µUSD and one model turn per case beyond a cap. By hand
/// and in no workflow, once per approval, after
/// `bench::dry_run_scores_and_controls` passed on the same host and commit:
///
/// ```sh
/// cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
/// cargo build --release --locked -p boneli-egress
/// mkdir -m 0700 <absolute path of a new directory in no clone of this project>
/// systemd-run --user --scope -q -p Delegate=yes \
///   env BONELI_SYS_TEST_CGROUP=self \
///   BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
///   BONELI_LIVE_DEBUG_PLAYBOOK_DIR=<absolute path of the playbook directory> \
///   BONELI_LIVE_BENCH_OUT=<absolute path of that new directory> \
///   BONELI_CLAUDE_CODE_BINARY=<the pinned linux-x64 claude> \
///   BONELI_EGRESS_BINARY=target/release/boneli-egress \
///   BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
///   cargo test -p boneli-cli --test boneli_cli_tests \
///   -- --ignored --nocapture --exact bench::measured_live
/// ```
///
/// **What is paid.** Nothing unless all three cases were calibrated in this
/// very round: until the command has said so, no session but a prepare's is
/// opened ([`Gate`]), and the test fails.
///
/// **What stays.** `BONELI_LIVE_BENCH_OUT` is the round's `--out` and is
/// checked before anything is paid ([`kept::open`]): it is empty or holds
/// only the lock of a try that was refused before its round started. A
/// directory a round started in, also one that paid nothing, is refused
/// ([`kept::claim`]): make a new one. It keeps the round's
/// directory, with the run logs and the transcripts, and the stage's
/// output, log, lines, code, hosts and search, also after a failure or a
/// panic; after a kill what was written until then, not searched for the
/// token. A file that holds the token is removed and named, and fails the
/// test. All but the run store is printed too ([`paid_stage`]) before any
/// of it is judged. It is private: the aggregate, the cost and the
/// duration may be published, nothing else.
///
/// **What a pass says.** The command ended with 0, all three cases were
/// calibrated and measured, each had at least a triage job, and the
/// commands of every paid job were searched for the cases' hidden values
/// ([`kept::measured`]). A miss passes: a case the model ends at triage is
/// a result, and then the search says which kinds of jobs never ran. A
/// pass shows nothing of those. The search sees what the runner had the
/// agent's pods run and write, not the pods' specification, their services
/// or the bytes of the workspace.
#[test]
#[ignore = "network: the real Messages API with the operator's token; by hand, once per approval"]
fn measured_live() {
    let _line = one_fixture_line();
    let token = live_path(LIVE_TOKEN_VAR);
    let books = live_path(LIVE_PLAYBOOK_VAR);
    let out = live_path(LIVE_OUT_VAR);
    let base = Base::new();
    let dir = &base.0;
    let (repo, forbidden) = lay_out(dir, &SET[..3]);
    let kept = evidence_dir(dir, &out);
    searchable(dir, &repo, &books);
    assert_eq!(Pass::run(dir, "pass-1").code, EXIT_OK, "the build");
    // A cutoff that admits the case from a real project.
    paid_round(dir, &token, &books, "2026-01-01", 30, 450_000);
    paid_stage(dir, &kept, PAID, &token).held(dir, &kept);
    let (code, lines, _) = printed(&kept, PAID);
    for line in &lines {
        for value in &forbidden {
            assert!(
                !line.contains(value.as_str()),
                "a forbidden value on standard output"
            );
        }
    }
    assert_eq!(code, EXIT_OK, "the paid round");
    if let Err(why) = measurement(&kept, PAID, &SET[..3]) {
        panic!("the paid round is no measurement: {why}");
    }
}
