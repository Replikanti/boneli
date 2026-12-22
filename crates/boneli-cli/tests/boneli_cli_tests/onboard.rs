//! `boneli onboard` end to end on a prepared host with no model (ADR-112,
//! D4): an agent's build of `boneli-acceptance`'s fixture project
//! `fixtures/replica-node`, without its `replica.toml` and `hidden/`, in a
//! scratch git repository, on the real adapters: the image store under
//! `[replica.agent]`'s pins, the real `boneli-egress` for every prepare,
//! the production tally (`UnixTally`) for the counted pods, and the
//! pinned claude for the environment job, which talks to the fake
//! Messages API. The fake proposes the fixture's hand configuration
//! through a `StructuredOutput` turn. Nothing reaches the real API.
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
    Broker, BrokerName, EgressError, EgressSession, EgressSessionId, Evidence, ImageOrigin, RepoUrl,
};
use boneli_cli::egress::Sessions;
use boneli_cli::log::Log;
use boneli_cli::onboard::record::Record;
use boneli_cli::sandbox::ADAPTERS;
use boneli_cli::wire::Seams;
use boneli_cli::wire::onboard::{Files, with};
use boneli_domain::{BuildId, BuildOutcome, CommitSha, EvidenceRef};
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
                "onboard::onboards_the_fixture",
                "--ignored",
                "--nocapture",
            ],
        )
        .env(ONBOARD_VAR, dir)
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
    assert!(stdout.contains("onboard-e2e: held"), "{stdout}");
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
fn config_text(dir: &Path) -> String {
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
         [env_builder]\nattempts = 3\ncost_micro_usd = 6000000\nduration_ms = 3600000\n\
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
/// and its one suite, judged as Node's runner.
fn proposal() -> Turn {
    let hand =
        fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica");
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
    let config_file = file(&dir, "boneli.toml", config_text(&dir).as_bytes());

    let api = Arc::new(FakeApi::new(
        dir.join("api"),
        marker,
        vec![
            Turn::Tool(
                "Bash",
                input(&[("command", "cat /tmp/boneli/request.json")]),
            ),
            // The structured output ends the session: no turn after it.
            proposal(),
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
    let commit = CommitSha::parse(&commit).expect("the fixture's commit");
    let files = Files {
        config: &config_file,
        repo: &repo,
        commit: &commit,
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
    assert!(api.broken().is_empty(), "{:?}", api.broken());
    assert_eq!(code, 0, "{line}");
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
    println!("onboard-e2e: held");
}
