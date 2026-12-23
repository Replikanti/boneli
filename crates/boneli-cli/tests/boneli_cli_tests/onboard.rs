//! `boneli onboard` end to end on a prepared host with no model (ADR-112,
//! D4): an agent's build of `boneli-acceptance`'s fixture project
//! `fixtures/replica-node`, without its `replica.toml` and `hidden/`, in a
//! scratch git repository, on the real adapters: the image store under
//! `[replica.agent]`'s pins, the real `boneli-egress` for every prepare,
//! the production tally (`UnixTally`) for the counted pods, and the
//! pinned claude for the environment job, which talks to the fake
//! Messages API. The fake proposes the fixture's hand configuration
//! through a `StructuredOutput` turn. Nothing reaches the real API. A
//! second onboarding of one attempt, whose proposal names another commit
//! in `[repository]`, ends `exhausted` at the check.
//!
//! The onboarding happens in a process of its own (this binary again, on
//! [`ONBOARD_VAR`]), alone in a cgroup as `boneli` must be; it panics on
//! the first check that does not hold.

use std::cell::Cell;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_agent_claude_code::DEFAULT_PROXY_PORT;
use boneli_app::{
    Broker, BrokerName, BuildStore, EgressError, EgressSession, EgressSessionId, Evidence,
    ImageOrigin, ReadyError, RepoUrl, replay_build,
};
use boneli_cli::egress::Sessions;
use boneli_cli::log::Log;
use boneli_cli::onboard::record::Record;
use boneli_cli::sandbox::ADAPTERS;
use boneli_cli::wire::Seams;
use boneli_cli::wire::onboard::{Files, with};
use boneli_domain::{AttemptRefusal, BuildId, BuildOutcome, CommitSha, EvidenceRef, TrialStep};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_git_cli::Transports;
use boneli_json::{Object, Value};
use boneli_store_fs::FsStore;

use crate::fake_api::{FakeApi, Turn, input};
use crate::run::{
    FIXTURE_URL, Mapped, Pointed, REPO_DIR, file, fixture_dir, fixture_repository_without, install,
    random_text,
};
use crate::support::{Cgroup, Scratch, config_in, named_binary, one_fixture_line};

/// Set to the scratch directory when this binary runs the onboarding.
const ONBOARD_VAR: &str = "BONELI_CLI_TEST_ONBOARD";

/// The fixture's two images, which `[replica.agent]` pins.
const NODE_DIGEST: &str = "sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb";
const POSTGRES_DIGEST: &str =
    "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac";

/// Sets up the scratch directory and runs `boneli onboard` there in a
/// cgroup of its own: the onboarding's own checks are in
/// [`onboards_the_fixture`].
#[test]
#[ignore = "host: needs a delegated cgroup, Linux 6.16, the static shim, the egress and the \
            pinned claude (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn onboard_end_to_end_on_the_fake_api() {
    in_a_cgroup(
        "onboard::onboards_the_fixture",
        ONBOARD_VAR,
        "onboard-e2e: held",
    );
}

/// `boneli onboard` of the fixture project on the real Messages API with
/// the operator's token and environment playbook (ADR-112, "Accept when";
/// #339 acceptance criterion 5). Run by hand, never in a workflow: each
/// run calls the model and costs up to 6 USD (3 attempts, a job at most
/// 2 USD, the build at most 6 USD, hard caps of `[env_builder]`). The
/// command, and what each line means, in [`onboards_the_fixture_live`].
#[test]
#[ignore = "network: calls the Anthropic API with the operator's subscription token and pulls \
            node:22 and postgres:17; host: a delegated cgroup, Linux 6.16; needs \
            BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE, BONELI_LIVE_ENV_PLAYBOOK_DIR, \
            BONELI_CLAUDE_CODE_BINARY, BONELI_EGRESS_BINARY and BONELI_SHIM_BINARY"]
fn onboard_live_on_the_fixture() {
    in_a_cgroup(
        "onboard::onboards_the_fixture_live",
        ONBOARD_LIVE_VAR,
        "onboard-live: held",
    );
}

/// Sets up the scratch directory with the shim, the egress and claude and
/// runs the test `child` there, this binary again with `var` naming the
/// directory, alone in a cgroup of its own; it holds when the child's
/// standard output has `held` and the cgroup no populated child is left.
fn in_a_cgroup(child: &str, var: &str, held: &str) {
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
            &["--exact", child, "--ignored", "--nocapture"],
        )
        .env(var, dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the onboarding");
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
    assert!(status.success(), "the onboarding failed: {status}");
    assert!(stdout.contains(held), "{stdout}");
    let left = cgroup.children();
    assert!(
        left.iter()
            .all(|(name, populated)| name == "leaf" || !populated),
        "{left:?}"
    );
}

/// The environment playbook and the four of the debugging line, with a
/// marker in their system text, which the fake API keys its main-loop
/// turns on.
fn playbooks(dir: &Path, marker: &str) {
    fs::create_dir(dir).expect("mkdir");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    for stage in ["triage", "reproduction", "root_cause", "fix", "environment"] {
        let text = format!(
            "format = 1\nid = \"e2e-{stage}\"\nstage = \"{stage}\"\nagent = \"claude-code\"\n\
             system = 'Placeholder system text for a no-model test, marker {marker}. Use the \
             tools as asked.'\n\
             task = 'Placeholder task for a no-model test ({stage}): follow the scripted turns.'\n"
        );
        file(dir, &format!("{stage}.toml"), text.as_bytes());
    }
}

/// The environment job's API sessions, all on the fake; their host lists
/// kept for the checks.
struct Api<'a> {
    _inner: &'a dyn Sessions,
    api: Arc<FakeApi>,
    opened: Cell<usize>,
    hosts: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Sessions for Api<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let n = self.opened.get() + 1;
        self.opened.set(n);
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hosts.to_vec());
        Ok(EgressSession {
            id: EgressSessionId::new(format!("fake-{n}")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: self.api.path.clone(),
            },
        })
    }

    fn finish(&self, _: &EgressSession) -> Result<Finished, EgressError> {
        let log = self
            .api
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

/// The configuration: the run's, the agent's keys with this directory's
/// files, `[replica.agent]` pinning the fixture's two images with the
/// acceptance's limits, and `[env_builder]` with a small budget.
fn config_text(dir: &Path, attempts: u32) -> String {
    let d = dir.display();
    format!(
        "{}[agent.claude_code]\nbinary = \"{d}/claude\"\ntoken_file = \"{d}/token\"\n\
         playbooks = \"{d}/playbooks\"\nmodel = \"haiku\"\nmax_turns = 10\n\
         max_job_cost_micro_usd = 250000\n{}\
         [replica.agent]\negress = [\"registry.npmjs.org:443\"]\n\
         [[replica.agent.images]]\nimage = \"library/node\"\ndigest = \"{NODE_DIGEST}\"\n\
         [[replica.agent.images]]\nimage = \"library/postgres\"\ndigest = \"{POSTGRES_DIGEST}\"\n\
         [replica.agent.max_pod]\nmemory_bytes = 12884901888\nprocesses = 1024\n\
         cpu_millis = 4000\nworkspace_bytes = 6442450944\nworkspace_inodes = 1000000\n\
         tmp_bytes = 5368709120\nshm_bytes = 67108864\n\
         [replica.agent.max_command]\nwall_ms = 2400000\noutput_bytes = 33554432\n\
         [env_builder]\nattempts = {attempts}\ncost_micro_usd = 6000000\nduration_ms = 3600000\n\
         [env_builder.job]\nmodel = \"haiku\"\nmax_turns = 10\n\
         max_job_cost_micro_usd = 2000000\nwall_ms = 600000\noutput_bytes = 16777216\n\
         [env_builder.pod]\nimage = \"library/node\"\ndigest = \"{NODE_DIGEST}\"\nuser = 1000\n\
         memory_bytes = 4294967296\nprocesses = 256\ncpu_millis = 2000\n\
         workspace_bytes = 67108864\nworkspace_inodes = 10000\ntmp_bytes = 268435456\n\
         shm_bytes = 67108864\n",
        config_in(dir, ""),
        ["triage", "reproduction", "root_cause", "fix"]
            .map(|job| format!(
                "[agent.claude_code.limits.{job}]\nwall_ms = 600000\noutput_bytes = 16777216\n"
            ))
            .concat()
    )
}

/// The proposal the fake's model makes: the fixture's hand configuration
/// with `extra` after it, and its one suite, judged as Node's runner.
fn proposal(extra: &str) -> Turn {
    let hand =
        fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica");
    let hand = format!("{hand}{extra}");
    let mut plan = Object::new();
    plan.insert("name", "node");
    plan.insert("runner", "node:test");
    let mut object = Object::new();
    object.insert("kind", "proposal");
    object.insert("config", hand);
    object.insert("suites", Value::Array(vec![Value::Object(plan)]));
    object.insert("question", "");
    Turn::Tool("StructuredOutput", Value::Object(object))
}

/// The onboarding itself, in the process
/// [`onboard_end_to_end_on_the_fake_api`] starts; on its own it does
/// nothing. The scratch directory stays the starting test's.
#[test]
#[ignore = "host: the process onboard_end_to_end_on_the_fake_api starts"]
fn onboards_the_fixture() {
    let Some(dir) = std::env::var_os(ONBOARD_VAR).map(PathBuf::from) else {
        return;
    };
    let commit = fixture_repository_without(&dir.join(REPO_DIR), &["replica.toml", "hidden"]);
    let tracked = crate::run::git(&dir.join(REPO_DIR), &["ls-files"]);
    assert!(
        tracked
            .lines()
            .all(|p| p != "replica.toml" && !p.starts_with("hidden/")),
        "{tracked}"
    );
    let marker = format!("boneli-marker-{}", random_text(24));
    playbooks(&dir.join("playbooks"), &marker);
    file(&dir, "token", random_text(40).as_bytes());
    let config_file = file(&dir, "boneli.toml", config_text(&dir, 3).as_bytes());

    let commit = CommitSha::parse(&commit).expect("the fixture's commit");
    let Played {
        code,
        line,
        api,
        hosts,
        claude_execs,
    } = play(
        &dir,
        &config_file,
        &commit,
        &marker,
        "api",
        // The structured output ends the session: no turn after it.
        proposal(""),
    );
    assert!(api.broken().is_empty(), "{:?}", api.broken());
    assert_eq!(code, 0, "{line}");
    // The request the agent read names the build's repository and commit,
    // which an adopted `[repository]` must name (ADR-112, D4).
    let stated = (
        format!("\"repository\":\"{FIXTURE_URL}\""),
        format!("\"commit\":\"{}\"", commit.as_str()),
    );
    assert!(
        api.tool_results()
            .iter()
            .any(|(_, _, text)| text.contains(&stated.0) && text.contains(&stated.1)),
        "no request.json with the build's repository and commit"
    );
    let words: Vec<&str> = line.split_whitespace().collect();
    let [ok, b, build, ready, r, record_ref] = words[..] else {
        panic!("the line: {line}");
    };
    assert_eq!(
        (ok, b, ready, r),
        ("ok:", "build", "ready", "record"),
        "{line}"
    );

    // The record and the build log, from the store the onboarding used.
    let store = FsStore::open(&dir.join("s")).expect("the store");
    let record = store
        .get(&EvidenceRef::parse(record_ref).expect("a reference"))
        .expect("the record in the store");
    let record = Record::parse(&record).expect("a record");
    let build = BuildId::new(build.to_owned()).expect("a build id");
    assert_eq!(record.build, build);
    assert!(
        matches!(record.outcome, BuildOutcome::Ready { agent: true, .. }),
        "{:?}",
        record.outcome
    );
    let (config_ref, origin) = record.config.clone().expect("a configuration");
    assert_eq!(origin, ImageOrigin::Agent);
    assert!(record.left.is_empty(), "{:?}", record.left);
    assert!(record.environment_egress.is_some());
    println!(
        "onboard-e2e: passed {:?}, cleanup {:?}",
        record.passed, record.cleanup
    );
    // A later command takes the configuration from the replayed build log,
    // never from the record.
    let ready = boneli_app::ready_config(&store, &store, &build).expect("a ready configuration");
    assert_eq!(ready.origin, ImageOrigin::Agent);
    assert_eq!(
        ready.bytes,
        store.get(&config_ref).expect("the configuration")
    );
    // The adopted configuration names the repository and commit the build
    // ran on, which the proposal did not name (ADR-112, D4).
    let text = String::from_utf8(ready.bytes).expect("UTF-8");
    let named = format!(
        "\n[repository]\nurl = \"{FIXTURE_URL}\"\ncommit = \"{}\"\n",
        commit.as_str()
    );
    assert!(text.contains(&named), "{text}");
    // One API session, the agent's one host; one claude exec.
    assert_eq!(
        *hosts.lock().unwrap_or_else(PoisonError::into_inner),
        [vec![String::from("api.anthropic.com:443")]]
    );
    assert_eq!(
        *claude_execs.lock().unwrap_or_else(PoisonError::into_inner),
        1
    );
    // Neither a git directory nor a process directory is left.
    let left: Vec<_> = fs::read_dir(dir.join("w"))
        .expect("work")
        .map(|e| e.expect("an entry").file_name())
        .filter(|n| n.to_string_lossy().starts_with("p-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // The command holds the store while it runs.
    drop(store);
    another_repository(&dir, &commit, &marker);
    println!("onboard-e2e: held");
}

/// A proposal whose `[repository]` names another commit than the one the
/// build runs on is refused at the check, so a build of one attempt ends
/// `exhausted` and gives no configuration (ADR-112, D4; review run 1 of
/// #421).
fn another_repository(dir: &Path, commit: &CommitSha, marker: &str) {
    let other = "1".repeat(40);
    assert_ne!(other, commit.as_str());
    let config_file = file(dir, "boneli-one.toml", config_text(dir, 1).as_bytes());
    let extra = format!("\n[repository]\nurl = \"{FIXTURE_URL}\"\ncommit = \"{other}\"\n");
    let Played {
        code,
        line,
        api,
        claude_execs,
        ..
    } = play(
        dir,
        &config_file,
        commit,
        marker,
        "api-other",
        proposal(&extra),
    );
    assert!(api.broken().is_empty(), "{:?}", api.broken());
    assert_eq!(code, 1, "{line}");
    let words: Vec<&str> = line.split_whitespace().collect();
    let [failed, b, build, exhausted, r, _] = words[..] else {
        panic!("the line: {line}");
    };
    assert_eq!(
        (failed, b, exhausted, r),
        ("failed:", "build", "exhausted", "record"),
        "{line}"
    );
    assert_eq!(
        *claude_execs.lock().unwrap_or_else(PoisonError::into_inner),
        1
    );
    let store = FsStore::open(&dir.join("s")).expect("the store");
    let build = BuildId::new(build.to_owned()).expect("a build id");
    let log = BuildStore::load(&store, &build).expect("the build log");
    let (replayed, _) = replay_build(&build, &log).expect("it replays");
    let [feedback] = replayed.feedback() else {
        panic!("{:?}", replayed.feedback());
    };
    let AttemptRefusal::Step { step, detail } = &feedback.refusal else {
        panic!("{:?}", feedback.refusal);
    };
    assert_eq!(*step, TrialStep::Check);
    assert!(detail.contains("repository: names another"), "{detail}");
    assert_eq!(refusal_key(detail), "repository", "{detail}");
    assert!(!detail.contains(&other), "{detail}");
    assert_eq!(
        boneli_app::ready_config(&store, &store, &build),
        Err(ReadyError::NotReady {
            outcome: "exhausted"
        })
    );
}

/// One onboarding of the scratch repository, run by [`with`].
struct Played {
    code: u8,
    line: String,
    api: Arc<FakeApi>,
    hosts: Arc<Mutex<Vec<Vec<String>>>>,
    claude_execs: Arc<Mutex<usize>>,
}

/// Runs `boneli onboard` of the scratch repository at `commit` under
/// `config_file`, with a fake API in `dir/<api_dir>` whose model reads the
/// request and answers `answer`.
fn play(
    dir: &Path,
    config_file: &Path,
    commit: &CommitSha,
    marker: &str,
    api_dir: &str,
    answer: Turn,
) -> Played {
    let api = Arc::new(FakeApi::new(
        dir.join(api_dir),
        marker.to_owned(),
        vec![
            Turn::Tool(
                "Bash",
                input(&[("command", "cat /tmp/boneli/request.json")]),
            ),
            answer,
        ],
        false,
    ));
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let claude_execs = Arc::new(Mutex::new(0usize));
    let mut seams = Seams::production().expect("the production wiring");
    seams.transports = Transports::HttpsAndFile;
    let to = RepoUrl::new(format!("file://{}", dir.join(REPO_DIR).display()));
    seams.git_view = Some(Box::new(move |inner| {
        Box::new(Mapped {
            inner,
            to: to.clone(),
        })
    }));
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
        let (api, hosts) = (Arc::clone(&api), Arc::clone(&hosts));
        seams.sessions_view = Some(Box::new(move |inner| {
            Box::new(Api {
                _inner: inner,
                api: Arc::clone(&api),
                opened: Cell::new(0),
                hosts: Arc::clone(&hosts),
            })
        }));
    }
    let repo = RepoUrl::new(String::from(FIXTURE_URL));
    let files = Files {
        config: config_file,
        repo: &repo,
        commit,
        replica: None,
    };
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let code = with(&files, ADAPTERS, seams, &mut out, &Log::stderr());
    let line = String::from_utf8(out).expect("UTF-8");
    println!(
        "onboard-e2e: exit {code} after {:.1} s: {}",
        started.elapsed().as_secs_f64(),
        line.trim()
    );
    for e in api.exchanges() {
        println!(
            "onboard-e2e: fake API {} -> {} (turn {:?})",
            e.line, e.status, e.turn
        );
    }
    Played {
        code,
        line,
        api,
        hosts,
        claude_execs,
    }
}

/// Set to the scratch directory when this binary runs the live onboarding.
const ONBOARD_LIVE_VAR: &str = "BONELI_CLI_TEST_ONBOARD_LIVE";

/// The operator's subscription token file, as the live tests of
/// `boneli-acceptance` take it.
pub(crate) const LIVE_TOKEN_VAR: &str = "BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE";

/// The directory of the operator's environment playbook, `system.md` and
/// `task.md`, as `boneli-acceptance`'s `env_builder::fixture` takes it.
const LIVE_PLAYBOOK_VAR: &str = "BONELI_LIVE_ENV_PLAYBOOK_DIR";

/// The live onboarding itself, in the process
/// [`onboard_live_on_the_fixture`] starts; on its own it does nothing.
/// The configuration is the end-to-end test's, with the operator's token
/// file, the environment job on `sonnet` with 40 turns (the env builder's
/// live acceptance, `docs/env-builder.md`) and no fake: the real
/// `boneli-egress` allows `api.anthropic.com:443` alone. The four
/// debugging playbooks are placeholders, which `onboard` never runs.
///
/// ```sh
/// cargo build --release --locked -p boneli-shim --target x86_64-unknown-linux-musl
/// cargo build --release --locked -p boneli-egress
/// systemd-run --user --scope -q -p Delegate=yes \
///   env BONELI_SYS_TEST_CGROUP=self \
///   BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE=<absolute path, mode 0600> \
///   BONELI_LIVE_ENV_PLAYBOOK_DIR=<absolute path of system.md and task.md> \
///   BONELI_CLAUDE_CODE_BINARY=<the pinned claude> \
///   BONELI_EGRESS_BINARY=target/release/boneli-egress \
///   BONELI_SHIM_BINARY=target/x86_64-unknown-linux-musl/release/boneli-shim \
///   cargo test -p boneli-cli --test boneli_cli_tests \
///   -- --ignored --nocapture --exact onboard::onboard_live_on_the_fixture
/// ```
///
/// It prints `onboard-live:` lines with the exit code, standard output's
/// line, the passes, the build's cost and duration from its replayed log
/// and the attempts' refusal steps, never a byte of the playbook, the
/// token, a proposal or a question, and holds on `Ready` with origin
/// `Agent`, the build's `[repository]` in the configuration
/// `ready_config` gives, and nothing left in `work`.
#[test]
#[ignore = "network: the process onboard_live_on_the_fixture starts"]
fn onboards_the_fixture_live() {
    let Some(dir) = std::env::var_os(ONBOARD_LIVE_VAR).map(PathBuf::from) else {
        return;
    };
    let token = live_path(LIVE_TOKEN_VAR);
    let books = live_path(LIVE_PLAYBOOK_VAR);
    let commit = fixture_repository_without(&dir.join(REPO_DIR), &["replica.toml", "hidden"]);
    let commit = CommitSha::parse(&commit).expect("the fixture's commit");
    live_playbooks(&books, &dir.join("playbooks"));
    let text = config_text(&dir, 3)
        .replacen(
            &format!("token_file = \"{}/token\"", dir.display()),
            &format!("token_file = \"{}\"", token.display()),
            1,
        )
        .replacen(
            "[env_builder.job]\nmodel = \"haiku\"\nmax_turns = 10\n",
            "[env_builder.job]\nmodel = \"sonnet\"\nmax_turns = 40\n",
            1,
        );
    assert!(text.contains("model = \"sonnet\""), "the job's model");
    assert!(
        text.contains(&format!("token_file = \"{}\"", token.display())),
        "the token file"
    );
    let config_file = file(&dir, "boneli.toml", text.as_bytes());

    let mut seams = Seams::production().expect("the production wiring");
    seams.transports = Transports::HttpsAndFile;
    let to = RepoUrl::new(format!("file://{}", dir.join(REPO_DIR).display()));
    seams.git_view = Some(Box::new(move |inner| {
        Box::new(Mapped {
            inner,
            to: to.clone(),
        })
    }));
    let repo = RepoUrl::new(String::from(FIXTURE_URL));
    let files = Files {
        config: &config_file,
        repo: &repo,
        commit: &commit,
        replica: None,
    };
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let logged = Tee::default();
    let code = with(&files, ADAPTERS, seams, &mut out, &Log::to(logged.clone()));
    let line = String::from_utf8(out).expect("UTF-8");
    println!(
        "onboard-live: exit {code} after {:.1} s: {}",
        started.elapsed().as_secs_f64(),
        line.trim()
    );
    let words: Vec<&str> = line.split_whitespace().collect();
    let [_, _, build, kind, _, record_ref] = words[..] else {
        panic!(
            "onboard-live: exit {code} without a build; its errors:\n{}",
            logged.errors()
        );
    };
    let store = FsStore::open(&dir.join("s")).expect("the store");
    let build = BuildId::new(build.to_owned()).expect("a build id");
    let log = BuildStore::load(&store, &build).expect("the build log");
    let (replayed, _) = replay_build(&build, &log).expect("it replays");
    let spent = replayed.spent();
    println!(
        "onboard-live: spent {} uUSD in {} ms, {} refused attempt(s)",
        spent.cost_micro_usd,
        spent.duration_ms,
        replayed.feedback().len(),
    );
    for f in replayed.feedback() {
        let (at, key) = match &f.refusal {
            AttemptRefusal::Step { step, detail } => (format!("{step:?}"), refusal_key(detail)),
            AttemptRefusal::Unsound(u) => (String::from("unsound"), format!("{:?}", u.rule)),
        };
        println!("onboard-live: attempt {} refused at {at}: {key}", f.attempt);
    }
    assert_eq!(code, 0, "{line}");
    assert_eq!(kind, "ready", "{line}");
    let record = store
        .get(&EvidenceRef::parse(record_ref).expect("a reference"))
        .expect("the record in the store");
    let record = Record::parse(&record).expect("a record");
    println!("onboard-live: passed {:?}", record.passed);
    let ready = boneli_app::ready_config(&store, &store, &build).expect("a ready configuration");
    assert_eq!(ready.origin, ImageOrigin::Agent);
    let text = String::from_utf8(ready.bytes).expect("UTF-8");
    let named = format!(
        "\n[repository]\nurl = \"{FIXTURE_URL}\"\ncommit = \"{}\"\n",
        commit.as_str()
    );
    assert!(
        text.contains(&named),
        "the configuration does not name the build's repository"
    );
    assert!(record.left.is_empty() && record.left_open.is_empty());
    let left: Vec<_> = fs::read_dir(dir.join("w"))
        .expect("work")
        .map(|e| e.expect("an entry").file_name())
        .filter(|n| n.to_string_lossy().starts_with("p-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    println!("onboard-live: held");
}

/// The key a check refusal names, never a value: the loader's
/// `the replica configuration is refused: <key>: ...` gives `<key>` when it
/// is a key path (`a-z`, `0-9`, `_`, `.`, `[`, `]`), anything else `other`.
fn refusal_key(detail: &str) -> String {
    let key = detail
        .strip_prefix("the replica configuration is refused: ")
        .and_then(|rest| rest.split_once(": "))
        .map(|(key, _)| key)
        .filter(|key| {
            !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.[]".contains(&b))
        });
    key.map_or_else(|| String::from("other"), String::from)
}

/// The absolute path `var` names.
pub(crate) fn live_path(var: &str) -> PathBuf {
    let path = std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("this test needs {var}"));
    assert!(path.is_absolute(), "{var} must be an absolute path");
    path
}

/// A playbook directory of `boneli`'s format at `to`: the operator's
/// environment playbook from `books` (`system.md`, `task.md`) and four
/// placeholders for the debugging line, which `onboard` never runs.
fn live_playbooks(books: &Path, to: &Path) {
    // The end-to-end test's five, whose texts the loader takes, then the
    // operator's environment playbook over its placeholder.
    playbooks(to, &format!("boneli-live-{}", random_text(24)));
    let read = |name: &str| {
        fs::read_to_string(books.join(name))
            .unwrap_or_else(|e| panic!("{LIVE_PLAYBOOK_VAR}/{name}: {e}"))
    };
    let environment = format!(
        "format = 1\nid = \"live-environment\"\nstage = \"environment\"\n\
         agent = \"claude-code\"\nsystem = {}\ntask = {}\n",
        toml_text(&read("system.md")),
        toml_text(&read("task.md"))
    );
    file(to, "environment.toml", environment.as_bytes());
}

/// The log on standard error, and a copy of it the test reads back.
#[derive(Clone, Default)]
struct Tee(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        std::io::stderr().write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

impl Tee {
    /// The log's error lines, one per line.
    fn errors(&self) -> String {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&all)
            .lines()
            .filter(|l| l.contains("\"level\":\"error\""))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// `text` as a TOML basic string: a quote and a backslash escaped, every
/// control character as `\uXXXX`.
fn toml_text(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
