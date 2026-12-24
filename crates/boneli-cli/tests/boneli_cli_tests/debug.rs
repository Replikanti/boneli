//! `boneli debug --dry-run` end to end on a prepared host with no model
//! (ADR-114, part 4): every stage of a debug run on the real adapters, on
//! `boneli-acceptance`'s fixture replica `fixtures/replica-node` with one
//! planted bug, `util/greet.js` without the space after `hello`. The
//! fixture's own suites do not load that file, so the base stays green.
//!
//! - The replica's `[repository] url` is an `https://` URL, as the format
//!   requires; a git program of the test's (`Seams::git`) hands every git
//!   call an `insteadOf` rule that maps it to a scratch `file://`
//!   repository. The rule covers every user of the git adapter: the
//!   fetch, the agent's workspaces and the verifier, which takes the
//!   adapter itself and not a view of it.
//! - The prepare goes through the real `boneli-egress`
//!   (registry.npmjs.org); each of the four agent jobs gets an egress
//!   session of its own, which here is a fake Messages API with that
//!   job's own script, served to the pinned claude on the shim's loopback
//!   port as in `run::run_end_to_end_on_the_fake_api`. Nothing reaches the
//!   real API.
//! - The verifier is the real `ReplicaVerifier` on real pods, and the
//!   forge the dry run's `MemoryForge`.
//!
//! [`debug_end_to_end_on_the_fake_api`] scripts a fix that adds the space
//! and requires `delivered`; [`wrong_fix_fails_the_gate_on_the_fake_api`]
//! scripts a fix that only adds a comment to the same file and requires
//! `gate_failed` and exit 1: a control that the real gate does not pass
//! everything. Each run happens in a process of its own (this binary
//! again, on [`DEBUG_VAR`]), alone in a cgroup as `boneli` must be, and
//! prints its stage times.

use std::cell::Cell;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_agent_claude_code::DEFAULT_PROXY_PORT;
use boneli_app::{
    Broker, BrokerName, EgressError, EgressSession, EgressSessionId, EventStore, Evidence,
};
use boneli_cli::debug::wire::{self as debug_wire, DebugArgs};
use boneli_cli::egress::Sessions;
use boneli_cli::log::Log;
use boneli_cli::sandbox::ADAPTERS;
use boneli_cli::wire::{Files, Seams};
use boneli_domain::{CommitSha, EvidenceRef, RunId, Transcript};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_git_cli::Transports;
use boneli_json::{Object, Value};
use boneli_store_fs::FsStore;

use crate::fake_api::{FakeApi, Turn, input};
use crate::run::{
    FIXTURE_URL, Pointed, REPO_DIR, file, fixture_dir, fixture_repository, flag, git, host_git,
    install, object, playbooks, random_text,
};
use crate::support::{Cgroup, Scratch, config_in, events, named_binary, one_fixture_line};

/// Set to the scratch directory when this binary runs the debug run.
const DEBUG_VAR: &str = "BONELI_CLI_TEST_DEBUG";

/// Which fix the fix job's script writes: [`RIGHT`] or [`WRONG`].
const FIX_VAR: &str = "BONELI_CLI_TEST_DEBUG_FIX";
const RIGHT: &str = "right";
const WRONG: &str = "wrong";

/// The planted file and its line with the bug.
const GREET: &str = "util/greet.js";
const BUGGY: &str = "module.exports = (name) => 'hello' + name;";

/// The test [`REPRODUCTION`] writes and its first line, which the root
/// cause job's first answer cites beside [`BUGGY`].
const REPRO_TEST: &str = "test/greet.test.js";
const REPRO_LINE: &str = "const test = require('node:test');";

/// The four jobs, in the order `DebugTicket` runs them, by the names the
/// egress sessions and the summary give them.
const JOBS: [&str; 4] = ["triage", "reproduction", "root_cause", "fix"];

/// The reproduction the reproduction job writes: it fails on the base on
/// an assertion and passes with the space back.
const REPRODUCTION: &str = "mkdir -p /workspace/test && cat > /workspace/test/greet.test.js <<'EOF'
const test = require('node:test');
const assert = require('node:assert');
const greet = require('../util/greet');

test('a greeting has a space before the name', () => {
  assert.strictEqual(greet('ada'), 'hello ada');
});
EOF";

/// The fix job's commands: the space back, or a comment that fixes
/// nothing (a code change, so the patch policy and the gate's own rule
/// for a fix that changes nothing outside the test both let it reach the
/// pods).
const RIGHT_FIX: &str =
    "printf '%s\\n' \"module.exports = (name) => 'hello ' + name;\" > /workspace/util/greet.js";
const WRONG_FIX: &str = "printf '%s\\n' '// Greets a guest by name.' >> /workspace/util/greet.js";

fn number(value: &Value) -> Option<u64> {
    value.as_number().and_then(boneli_json::Number::as_u64)
}

fn bash(command: &str) -> Turn {
    Turn::Tool("Bash", input(&[("command", command)]))
}

/// The scripts of the four jobs, each on its own fake API. The root cause
/// job first cites the reproduction test beside the base line, which
/// claude's own check hands back (ADR-128), and then only the base line.
fn scripts(fix: &str) -> [Vec<Turn>; 4] {
    let mut verdict = Object::new();
    verdict.insert("verdict", "ready");
    verdict.insert("questions", Value::Array(Vec::new()));
    let analysis = |cited: &[(&str, &str)]| {
        let citations = cited.iter().map(|&(path, quote)| {
            let mut citation = Object::new();
            citation.insert("path", path);
            citation.insert("line", Value::from(1u64));
            citation.insert("quote", quote);
            Value::Object(citation)
        });
        let mut analysis = Object::new();
        analysis.insert(
            "analysis",
            "greet joins hello and the name without a space between them.",
        );
        analysis.insert("citations", Value::Array(citations.collect()));
        Turn::Tool("StructuredOutput", Value::Object(analysis))
    };
    let fix = if fix == RIGHT { RIGHT_FIX } else { WRONG_FIX };
    // A structured output ends its session: no turn after it.
    [
        vec![Turn::Tool("StructuredOutput", Value::Object(verdict))],
        vec![bash(REPRODUCTION), Turn::Text("done".to_owned())],
        vec![
            Turn::Tool("Read", input(&[("file_path", "/workspace/util/greet.js")])),
            analysis(&[(GREET, BUGGY), (REPRO_TEST, REPRO_LINE)]),
            analysis(&[(GREET, BUGGY)]),
        ],
        vec![bash(fix), Turn::Text("done".to_owned())],
    ]
}

/// The run in a process of its own with the fix `fix`; its standard
/// output. Panics when it did not hold or left a process behind.
fn debug_line(fix: &str) -> String {
    let _line = one_fixture_line();
    let scratch = Scratch::new();
    let dir = scratch.path();
    install(
        &named_binary("BONELI_SHIM_BINARY"),
        &dir.join("shim"),
        "0755",
    );
    install(
        &named_binary("BONELI_EGRESS_BINARY"),
        &dir.join("egress"),
        "0755",
    );
    install(
        &named_binary("BONELI_CLAUDE_CODE_BINARY"),
        &dir.join("claude"),
        "0644",
    );
    let cgroup = Cgroup::new();
    let mut child = cgroup
        .command(
            &std::env::current_exe().expect("current_exe"),
            &[
                "--exact",
                "debug::debugs_the_fixture",
                "--ignored",
                "--nocapture",
            ],
        )
        .env(DEBUG_VAR, dir)
        .env(FIX_VAR, fix)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the run");
    let mut stderr = child.stderr.take().expect("its stderr");
    let printer = std::thread::spawn(move || {
        let mut all = String::new();
        stderr.read_to_string(&mut all).expect("read stderr");
        all
    });
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .expect("its stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    let status = child.wait().expect("wait");
    let stderr = printer.join().expect("the printer");
    print!("{stdout}");
    eprint!("{stderr}");
    assert!(status.success(), "the debug run failed: {status}");
    assert!(stdout.contains("debug-e2e: held"), "{stdout}");
    let left = cgroup.children();
    assert!(
        left.iter()
            .all(|(name, populated)| name == "leaf" || !populated),
        "{left:?}"
    );
    stdout
}

/// A fix that adds the space back: `delivered` on the memory forge, every
/// fix check passed.
#[test]
#[ignore = "host: needs a delegated cgroup, the static shim, the egress and the pinned claude \
            (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn debug_end_to_end_on_the_fake_api() {
    let stdout = debug_line(RIGHT);
    assert!(stdout.contains("outcome delivered"), "{stdout}");
}

/// A fix that only adds a comment: the real fix gate fails it, and the run
/// ends with 1.
#[test]
#[ignore = "host: needs a delegated cgroup, the static shim, the egress and the pinned claude \
            (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn wrong_fix_fails_the_gate_on_the_fake_api() {
    let stdout = debug_line(WRONG);
    assert!(stdout.contains("outcome gate_failed"), "{stdout}");
}

/// The egress sessions of a debug run: the real egress for the prepare,
/// then one fake API per job, in order; the hosts of every open kept for
/// the checks.
struct PerJob<'a> {
    inner: &'a dyn Sessions,
    apis: Vec<Arc<FakeApi>>,
    opened: Cell<usize>,
    hosts: Arc<Mutex<Vec<Vec<String>>>>,
}

impl PerJob<'_> {
    fn api(&self, n: usize) -> &FakeApi {
        n.checked_sub(2)
            .and_then(|i| self.apis.get(i))
            .unwrap_or_else(|| panic!("session {n} is not one of the four jobs'"))
    }
}

impl Sessions for PerJob<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let n = self.opened.get() + 1;
        self.opened.set(n);
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hosts.to_vec());
        if n == 1 {
            return self.inner.open(hosts);
        }
        Ok(EgressSession {
            id: EgressSessionId::new(format!("fake-{n}")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: self.api(n).path.clone(),
            },
        })
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let Some(n) = session
            .id
            .as_str()
            .strip_prefix("fake-")
            .and_then(|n| n.parse::<usize>().ok())
        else {
            return self.inner.finish(session);
        };
        let log = self
            .api(n)
            .exchanges()
            .iter()
            .map(|e| format!("served {}\n", e.line))
            .collect::<String>()
            .into_bytes();
        Ok(Finished {
            log,
            end: SessionEnd::Whole,
        })
    }
}

/// The log, kept for the stage times and written to standard error.
#[derive(Clone)]
struct Kept(Arc<Mutex<Vec<u8>>>);

impl Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        std::io::stderr().write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

/// The git program the adapter runs: the host's, with every URL of the
/// replica mapped to the scratch repository.
fn mapping_git(dir: &Path, repo: &Path) -> PathBuf {
    let script = format!(
        "#!/bin/sh\nexec '{}' -c 'url.file://{}.insteadOf={FIXTURE_URL}' \"$@\"\n",
        host_git().display(),
        repo.display()
    );
    let staged = file(dir, "git.staged", script.as_bytes());
    let to = dir.join("git");
    install(&staged, &to, "0755");
    fs::remove_file(staged).expect("remove the staged script");
    to
}

/// Prints the time from each mark of the run's own log to the next: each
/// stage's start, each egress session's open (the prepare's, inside
/// `prepare`, and each job's, inside `debug`) and the outcome. A job's
/// line so holds the job and the gate after it (the reproduction gate
/// after `reproduction`, the citations after `root_cause`, the patch
/// check and the fix gate after `fix`), and `seal` the image pulls.
fn stage_times(log: &[u8], total_s: f64) {
    let lines = events(log);
    let t = |o: &Object| o.get("t").and_then(number).expect("a time");
    let Some(start) = lines.first().map(t) else {
        return;
    };
    let mut marks: Vec<(String, u64)> = Vec::new();
    for line in &lines {
        let event = line.get("event").and_then(Value::as_str).unwrap_or("");
        let name = match event {
            "debug.stage" => line.get("stage").and_then(Value::as_str).map(str::to_owned),
            "egress.opened" => line
                .get("phase")
                .and_then(Value::as_str)
                .map(|p| format!("  {p} session")),
            "debug.outcome" => Some(String::from("outcome")),
            "debug.summary" => Some(String::from("summary")),
            _ => None,
        };
        if let Some(name) = name {
            marks.push((name, t(line)));
        }
    }
    let mut stages: Vec<(String, u64)> = Vec::new();
    for (i, (name, at)) in marks.iter().enumerate() {
        let next = marks.get(i + 1).map_or(*at, |(_, t)| *t);
        stages.push((name.clone(), next.saturating_sub(*at)));
    }
    for (name, ms) in stages {
        #[expect(
            clippy::cast_precision_loss,
            reason = "milliseconds of a run, printed in seconds"
        )]
        let s = ms as f64 / 1000.0;
        println!("debug-e2e: mark {name}: {s:.1} s");
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "milliseconds of a run, printed in seconds"
    )]
    let from_start = marks.last().map_or(0, |(_, t)| t - start) as f64 / 1000.0;
    println!(
        "debug-e2e: first log line to summary {from_start:.1} s, whole command {total_s:.1} s"
    );
}

/// The run itself, in the process [`debug_line`] starts; on its own it
/// does nothing. The scratch directory stays the starting test's.
#[test]
#[ignore = "host: the process the debug host tests start"]
fn debugs_the_fixture() {
    let Some(dir) = std::env::var_os(DEBUG_VAR).map(PathBuf::from) else {
        return;
    };
    let fix = std::env::var(FIX_VAR).expect("which fix");
    let repo = dir.join(REPO_DIR);
    fixture_repository(&repo);
    let original = fs::read_to_string(fixture_dir().join(GREET)).expect("greet.js");
    let planted = original.replace("'hello '", "'hello'");
    assert_eq!(planted.lines().next(), Some(BUGGY), "the plant");
    fs::write(repo.join(GREET), &planted).expect("plant the bug");
    git(&repo, &["commit", "-q", "-a", "-m", "greet: no space"]);
    let base = git(&repo, &["rev-parse", "HEAD"]).trim().to_owned();
    let refs_before = git(&repo, &["for-each-ref"]);
    let git_program = mapping_git(&dir, &repo);

    let marker = format!("boneli-marker-{}", random_text(24));
    playbooks(&dir.join("playbooks"), &marker);
    file(&dir, "token", random_text(40).as_bytes());
    let replica = format!(
        "{}\n[repository]\nurl = \"{FIXTURE_URL}\"\ncommit = \"{base}\"\n",
        fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica")
    );
    let replica = file(&dir, "replica.toml", replica.as_bytes());
    let ticket = file(
        &dir,
        "ticket.toml",
        b"source = \"github\"\nkey = \"acme/app#1\"\ntitle = \"The greeting runs hello into the name\"\n\
          body = \"A placeholder report for a no-model run: greet('ada') gives helloada.\"\n",
    );
    let d = dir.display();
    let text = format!(
        "{}[agent.claude_code]\nbinary = \"{d}/claude\"\ntoken_file = \"{d}/token\"\n\
         playbooks = \"{d}/playbooks\"\nmodel = \"haiku\"\nmax_turns = 10\n\
         max_job_cost_micro_usd = 250000\n{}\
         [debug.budget]\ncost_micro_usd = 1000000\nduration_ms = 3600000\n",
        config_in(&dir, ""),
        JOBS.map(|job| format!(
            "[agent.claude_code.limits.{job}]\nwall_ms = 600000\noutput_bytes = 16777216\n"
        ))
        .concat()
    );
    let config_file = file(&dir, "boneli.toml", text.as_bytes());

    let apis: Vec<Arc<FakeApi>> = JOBS
        .iter()
        .zip(scripts(&fix))
        .map(|(job, script)| {
            Arc::new(FakeApi::new(
                dir.join(format!("api-{job}")),
                marker.clone(),
                script,
                false,
            ))
        })
        .collect();
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let claude_execs = Arc::new(Mutex::new(0usize));
    let mut seams = Seams::production().expect("the production wiring");
    seams.transports = Transports::HttpsAndFile;
    seams.git = git_program;
    {
        let claude_execs = Arc::clone(&claude_execs);
        seams.sandbox_view = Some(Box::new(move |inner| {
            Box::new(Pointed {
                inner,
                port: DEFAULT_PROXY_PORT,
                claude_execs: Arc::clone(&claude_execs),
            })
        }));
    }
    {
        let (apis, hosts) = (apis.clone(), Arc::clone(&hosts));
        seams.sessions_view = Some(Box::new(move |inner| {
            Box::new(PerJob {
                inner,
                apis: apis.clone(),
                opened: Cell::new(0),
                hosts: Arc::clone(&hosts),
            })
        }));
    }
    let files = Files {
        config: &config_file,
        replica: &replica,
        ticket: &ticket,
    };
    let args = DebugArgs {
        base: CommitSha::parse(&base).expect("the base"),
        previous: None,
        dry_run: true,
    };
    let kept = Kept(Arc::new(Mutex::new(Vec::new())));
    let log = Log::to(kept.clone());
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let code = debug_wire::with(&files, &args, ADAPTERS, seams, &mut out, &log);
    let total = started.elapsed().as_secs_f64();
    let line = String::from_utf8(out).expect("UTF-8");
    println!(
        "debug-e2e: {fix} fix, exit {code} after {total:.1} s: {}",
        line.trim()
    );
    stage_times(
        &kept.0.lock().unwrap_or_else(PoisonError::into_inner),
        total,
    );
    for (job, api) in JOBS.iter().zip(&apis) {
        for e in api.exchanges() {
            println!(
                "debug-e2e: {job} fake API {} -> {} (turn {:?})",
                e.line, e.status, e.turn
            );
        }
        assert!(api.broken().is_empty(), "{job}: {:?}", api.broken());
        let main_turns = api.exchanges().iter().filter(|e| e.turn.is_some()).count();
        assert!(main_turns >= 1, "{job}: no main-loop request");
    }
    // The root cause job's first answer cited the test and was handed back
    // in the pod; the gates below see the corrected one.
    let handed_back: Vec<String> = apis[2]
        .tool_results()
        .into_iter()
        .filter(|(_, is_error, _)| *is_error)
        .map(|(_, _, text)| text)
        .collect();
    println!("debug-e2e: root_cause handed back {handed_back:?}");
    assert!(
        matches!(&handed_back[..], [one] if one.contains("/citations/1/path: must NOT be valid")),
        "{handed_back:?}"
    );

    // What the line says.
    let delivered = fix == RIGHT;
    let words: Vec<&str> = line.split_whitespace().collect();
    let after = |key: &str| {
        words
            .iter()
            .skip_while(|w| **w != key)
            .nth(1)
            .copied()
            .unwrap_or_else(|| panic!("no {key} in {line}"))
    };
    let run_id = after("run");
    assert!(run_id.starts_with("dry-"), "{line}");
    if delivered {
        assert_eq!(code, 0, "{line}");
        assert!(line.starts_with("ok: run "), "{line}");
        assert_eq!(after("outcome"), "delivered", "{line}");
        assert_eq!(after("pull_request"), "pull-1", "{line}");
    } else {
        assert_eq!(code, 1, "{line}");
        assert!(line.starts_with("failed: run "), "{line}");
        assert_eq!(after("outcome"), "gate_failed", "{line}");
        assert!(!words.contains(&"pull_request"), "{line}");
    }

    // The summary, from the store the line names.
    let store = FsStore::open(Path::new(after("store"))).expect("the store the line names");
    let get = |reference: &str| {
        store
            .get(&EvidenceRef::parse(reference).expect("a reference"))
            .expect("in the run's store")
    };
    let limits = boneli_json::Limits::new(1 << 20, 16, 100_000).expect("limits");
    let Value::Object(summary) = boneli_json::parse(&get(after("summary")), &limits).expect("JSON")
    else {
        panic!("no object");
    };
    println!(
        "debug-e2e: summary {}",
        boneli_json::to_string(&Value::Object(summary.clone())).expect("JSON")
    );
    assert_eq!(flag(&summary, "held"), delivered);
    assert!(flag(&summary, "dry_run"));
    assert_eq!(summary.get("failure"), Some(&Value::Null));
    assert_eq!(summary.get("cleanup"), Some(&Value::Array(Vec::new())));
    assert_eq!(summary.get("base"), Some(&Value::from(base.as_str())));
    let check = object(summary.get("base_check"));
    assert!(flag(check, "green"), "{check:?}");
    let outcome = object(summary.get("outcome"));
    let gates = object(summary.get("gates"));
    assert_eq!(
        gates.get("reproduction"),
        Some(&Value::from("failed_on_assertion")),
        "{gates:?}"
    );
    assert_eq!(
        gates.get("citations"),
        Some(&Value::Array(vec![Value::from("verified")])),
        "{gates:?}"
    );
    let fix_checks = object(gates.get("fix"));
    if delivered {
        assert_eq!(outcome.get("kind"), Some(&Value::from("delivered")));
        assert_eq!(outcome.get("pull_request"), Some(&Value::from("pull-1")));
        for key in [
            "reproduction_test",
            "reproduction_test_unchanged",
            "previously_green_tests",
        ] {
            assert_eq!(
                fix_checks.get(key),
                Some(&Value::from("passed")),
                "{key}: {fix_checks:?}"
            );
        }
        // Neither check is declared: the gate takes that when it is not
        // required.
        for key in ["lint", "typecheck"] {
            let status = object(object(fix_checks.get(key)).get("status"));
            assert_eq!(
                status.get("kind"),
                Some(&Value::from("not_configured")),
                "{key}"
            );
            let detail = status.get("detail").and_then(Value::as_str).unwrap_or("");
            assert!(detail.contains("NotDeclared"), "{key}: {detail}");
        }
        let Some(Value::Array(forge)) = summary.get("forge") else {
            panic!("no forge references");
        };
        assert_eq!(forge.len(), 1, "{forge:?}");
    } else {
        assert_eq!(outcome.get("kind"), Some(&Value::from("gate_failed")));
        let failure = object(outcome.get("failure"));
        assert_eq!(
            failure.get("kind"),
            Some(&Value::from("fix_check_failed")),
            "{failure:?}"
        );
        assert_eq!(
            fix_checks.get("reproduction_test"),
            Some(&Value::from("failed_on_assertion")),
            "{fix_checks:?}"
        );
        assert_eq!(summary.get("forge"), Some(&Value::Array(Vec::new())));
    }

    // Five egress logs: the prepare's and one per job, each in the store.
    let logs = object(summary.get("egress_logs"));
    let Some(Value::String(prepare)) = logs.get("prepare") else {
        panic!("no prepare log: {logs:?}");
    };
    println!("debug-e2e: prepare log of {} bytes", get(prepare).len());
    let Some(Value::Array(job_logs)) = logs.get("jobs") else {
        panic!("no job logs: {logs:?}");
    };
    let names: Vec<_> = job_logs
        .iter()
        .map(|j| object(Some(j)).get("job").and_then(Value::as_str))
        .collect();
    assert_eq!(names, JOBS.map(Some), "{job_logs:?}");
    for j in job_logs {
        let Some(Value::String(reference)) = object(Some(j)).get("log") else {
            panic!("a job without its log: {j:?}");
        };
        assert!(!get(reference).is_empty(), "an empty job log: {j:?}");
    }

    // Every transcript the stored run log names resolves in the store.
    let id = RunId::new(run_id.to_owned());
    let run_log = EventStore::load(&store, &id).expect("the run log");
    let (run, _) = boneli_app::replay(&id, &run_log).expect("it replays");
    assert_eq!(
        run.transcripts().len(),
        JOBS.len(),
        "{:?}",
        run.transcripts()
    );
    for t in run.transcripts() {
        let Transcript::Stored(reference) = &t.transcript else {
            panic!("a transcript not stored: {t:?}");
        };
        assert!(!store.get(reference).expect("in the store").is_empty());
    }
    let Some(Value::Array(jobs)) = summary.get("jobs") else {
        panic!("no jobs");
    };
    assert_eq!(jobs.len(), JOBS.len(), "{jobs:?}");
    for j in jobs {
        let j = object(Some(j));
        println!(
            "debug-e2e: job {} status {} turns {} charged {} uUSD",
            j.get("job").and_then(Value::as_str).unwrap_or("?"),
            j.get("status").and_then(Value::as_str).unwrap_or("?"),
            j.get("num_turns").and_then(number).unwrap_or(0),
            j.get("charged_micro_usd").and_then(number).unwrap_or(0)
        );
    }
    let after_release = object(object(summary.get("layer_disk")).get("after_release"));
    assert_eq!(
        after_release.get("kept"),
        Some(&Value::from(0u64)),
        "{after_release:?}"
    );

    // The replica's list for the prepare, the agent's for each job; one
    // claude exec per job.
    let api_host = vec![String::from("api.anthropic.com:443")];
    let mut expected = vec![vec![String::from("registry.npmjs.org:443")]];
    expected.extend(std::iter::repeat_n(api_host, JOBS.len()));
    assert_eq!(
        *hosts.lock().unwrap_or_else(PoisonError::into_inner),
        expected
    );
    assert_eq!(
        *claude_execs.lock().unwrap_or_else(PoisonError::into_inner),
        JOBS.len()
    );
    // Nothing pushed, and neither a git directory nor a process directory
    // is left.
    assert_eq!(git(&repo, &["for-each-ref"]), refs_before);
    let left: Vec<_> = fs::read_dir(dir.join("w"))
        .expect("work")
        .map(|e| e.expect("an entry").file_name())
        .filter(|n| n.to_string_lossy().starts_with("p-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    println!("debug-e2e: held");
}
