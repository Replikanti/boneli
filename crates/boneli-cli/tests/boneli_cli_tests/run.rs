//! `boneli run` end to end on a prepared host with no model (ADR-106,
//! D10): every stage of the run, on the real adapters, on `boneli-acceptance`'s
//! fixture replica `fixtures/replica-node` with a `[repository]` of a
//! scratch git repository, through the real `boneli-egress` for the
//! prepare, a fake `CONNECT` proxy for the probe and the fake Messages API
//! for the triage job, which the pinned claude talks to. Nothing reaches
//! the real API: the probe's control gets its tunnel from the fake proxy,
//! and claude's base URL is the fake's.
//!
//! The run happens in a process of its own (this binary again, on
//! [`RUN_VAR`]), alone in a cgroup as `boneli` must be; it panics on the
//! first check that does not hold.

use std::cell::Cell;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boneli_agent_claude_code::DEFAULT_PROXY_PORT;
use boneli_app::{
    BranchName, Broker, BrokerName, CheckoutId, Command, CommitInfo, EgressError, EgressSession,
    EgressSessionId, Evidence, ExecResult, Git, GitError, LayerRef, Limits, RelativePath, RepoUrl,
    Sandbox, SandboxError, SandboxId, SandboxSpec, ServiceRefusals, TreeFiles, WorkspaceChanges,
    WorkspaceExport,
};
use boneli_cli::egress::Sessions;
use boneli_cli::log::Log;
use boneli_cli::sandbox::ADAPTERS;
use boneli_cli::wire::{self, Files, Seams};
use boneli_domain::{CommitSha, EvidenceRef, Patch, UnreadablePath};
use boneli_egress_process::{Finished, SessionEnd};
use boneli_git_cli::Transports;
use boneli_json::{Object, Value};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_store_fs::FsStore;

use crate::fake_api::{FakeApi, Turn, input};
use crate::support::{Cgroup, Scratch, config_in, named_binary, one_fixture_line};

/// Set to the scratch directory when this binary runs the run.
const RUN_VAR: &str = "BONELI_CLI_TEST_RUN";

/// The URL the replica names; the git view maps it to the scratch
/// repository.
pub(crate) const FIXTURE_URL: &str = "https://example.org/boneli/replica-node-fixture";

/// The fixture's base, kept for the git view.
pub(crate) const REPO_DIR: &str = "repo";

pub(crate) fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../boneli-acceptance/fixtures/replica-node")
}

/// The host's git, for the scratch repository only.
pub(crate) fn host_git() -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH");
    std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|p| p.is_file())
        .expect("git on PATH")
}

pub(crate) fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Process::new(host_git())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("GIT_AUTHOR_NAME", "boneli")
        .env("GIT_AUTHOR_EMAIL", "boneli@example.org")
        .env("GIT_COMMITTER_NAME", "boneli")
        .env("GIT_COMMITTER_EMAIL", "boneli@example.org")
        .env("GIT_AUTHOR_DATE", "2026-12-18T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-18T00:00:00Z")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).expect("UTF-8")
}

/// The fixture, but its `replica.toml`, committed in a scratch
/// repository; the commit.
pub(crate) fn fixture_repository(dir: &Path) -> String {
    fixture_repository_without(dir, &["replica.toml"])
}

/// The fixture without the entries `skip` names at its top level,
/// committed in a scratch repository; the commit.
pub(crate) fn fixture_repository_without(dir: &Path, skip: &[&str]) -> String {
    fn copy(from: &Path, to: &Path, skip: &[&str]) {
        fs::create_dir_all(to).expect("mkdir");
        for entry in fs::read_dir(from).expect("the fixture") {
            let entry = entry.expect("an entry");
            let path = entry.path();
            let name = entry.file_name();
            if skip.iter().any(|s| name == *s) {
                continue;
            }
            if path.is_dir() {
                copy(&path, &to.join(&name), &[]);
            } else {
                fs::copy(&path, to.join(&name)).expect("copy");
            }
        }
    }
    copy(&fixture_dir(), dir, skip);
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "fixture"]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

/// Installs `from` at `to` with `mode`, through a child, so that no other
/// fork holds a write descriptor to a file that is executed.
pub(crate) fn install(from: &Path, to: &Path, mode: &str) {
    let status = Process::new("install")
        .args(["-m", mode])
        .arg(from)
        .arg(to)
        .status()
        .expect("run install");
    assert!(status.success());
}

/// The four playbooks with a marker in their system text, which the fake
/// API keys its main-loop turns on.
pub(crate) fn playbooks(dir: &Path, marker: &str) {
    fs::create_dir(dir).expect("mkdir");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    for stage in ["triage", "reproduction", "root_cause", "fix"] {
        let text = format!(
            "format = 1\nid = \"e2e-{stage}\"\nstage = \"{stage}\"\nagent = \"claude-code\"\n\
             system = 'Placeholder system text for a no-model test, marker {marker}. Use the \
             tools as asked.'\n\
             task = 'Placeholder task for a no-model test ({stage}): follow the scripted turns.'\n"
        );
        let path = dir.join(format!("{stage}.toml"));
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

pub(crate) fn random_text(n: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut raw = vec![0u8; n];
    boneli_https::fill_random(&mut raw).expect("random");
    raw.iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect()
}

/// Sets up the scratch directory and runs `boneli run` there in a cgroup
/// of its own: the run's own checks are in [`runs_the_fixture`].
#[test]
#[ignore = "host: needs a delegated cgroup, the static shim, the egress and the pinned claude \
            (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn run_end_to_end_on_the_fake_api() {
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
                "run::runs_the_fixture",
                "--ignored",
                "--nocapture",
            ],
        )
        .env(RUN_VAR, dir)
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
    assert!(status.success(), "the run failed: {status}");
    assert!(stdout.contains("e2e: held"), "{stdout}");
    let left = cgroup.children();
    assert!(
        left.iter()
            .all(|(name, populated)| name == "leaf" || !populated),
        "{left:?}"
    );
}

/// The fake `CONNECT` proxy of the probe: a tunnel answer for
/// `api.anthropic.com:443`, which it then closes, and `403` for anything
/// else, each written to a log of the egress proxy's format.
struct FakeProxy {
    path: String,
    log: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
}

impl FakeProxy {
    fn new(path: &Path) -> FakeProxy {
        let listener = UnixListener::bind(path).expect("bind the fake proxy");
        listener.set_nonblocking(true).expect("nonblocking");
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let log = Arc::clone(&log);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut id = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            id += 1;
                            answer(stream, id, &log);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                }
            });
        }
        FakeProxy {
            path: path.to_str().expect("UTF-8").to_owned(),
            log,
            stop,
        }
    }

    fn log(&self) -> Vec<u8> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for FakeProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_millis()
}

fn answer(stream: UnixStream, id: u64, log: &Mutex<Vec<u8>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => return,
            Ok(_) if header == "\r\n" => break,
            Ok(_) => {}
        }
    }
    let target = line
        .strip_prefix("CONNECT ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or("")
        .to_owned();
    let (host, port) = target.rsplit_once(':').unwrap_or((target.as_str(), "0"));
    let allowed = target == "api.anthropic.com:443";
    let record = format!(
        "{} t={} id={id} host={host} port={port}\n",
        if allowed { "allowed" } else { "refused" },
        now_ms()
    );
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend_from_slice(record.as_bytes());
    let mut stream = reader.into_inner();
    let reply: &[u8] = if allowed {
        b"HTTP/1.1 200 Connection established\r\n\r\n"
    } else {
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    };
    let _ = stream.write_all(reply);
}

/// The run's three sessions: the real egress for the prepare, the fake
/// proxy for the probe, the fake API for the job; the hosts of every open
/// kept for the checks.
struct Three<'a> {
    inner: &'a dyn Sessions,
    proxy: Arc<FakeProxy>,
    api: Arc<FakeApi>,
    opened: Cell<usize>,
    hosts: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Sessions for Three<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let n = self.opened.get() + 1;
        self.opened.set(n);
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hosts.to_vec());
        let socket = match n {
            1 => return self.inner.open(hosts),
            2 => self.proxy.path.clone(),
            _ => self.api.path.clone(),
        };
        Ok(EgressSession {
            id: EgressSessionId::new(format!("fake-{n}")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket,
            },
        })
    }

    fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        let log = match session.id.as_str() {
            "fake-2" => self.proxy.log(),
            id if id.starts_with("fake-") => self
                .api
                .exchanges()
                .iter()
                .map(|e| format!("served {}\n", e.line))
                .collect::<String>()
                .into_bytes(),
            _ => return self.inner.finish(session),
        };
        Ok(Finished {
            log,
            end: SessionEnd::Whole,
        })
    }
}

/// The git port with the fixture's URL taken as the scratch repository.
pub(crate) struct Mapped<'a> {
    pub(crate) inner: &'a dyn Git,
    pub(crate) to: RepoUrl,
}

impl Git for Mapped<'_> {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        if repo.as_str() == FIXTURE_URL {
            self.inner.fetch_base(&self.to, base)
        } else {
            self.inner.fetch_base(repo, base)
        }
    }
    fn read(&self, c: &CheckoutId, p: &RelativePath) -> Result<Option<Vec<u8>>, GitError> {
        self.inner.read(c, p)
    }
    fn files(&self, c: &CheckoutId) -> Result<TreeFiles, GitError> {
        self.inner.files(c)
    }
    fn with_files(
        &self,
        c: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        self.inner.with_files(c, files)
    }
    fn snapshot(&self, c: &CheckoutId) -> Result<Vec<u8>, GitError> {
        self.inner.snapshot(c)
    }
    fn diff(&self, c: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        self.inner.diff(c, workspace)
    }
    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        self.inner.changes_between(from, to)
    }
    fn apply(&self, c: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        self.inner.apply(c, diff)
    }
    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        self.inner.patch_between(base, after)
    }
    fn push(
        &self,
        c: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        self.inner.push(c, branch, commit)
    }
}

/// The sandbox port with claude's exec pointed at the fake API: its base
/// URL on the shim's loopback port, which `NO_PROXY` keeps direct.
pub(crate) struct Pointed<'a> {
    pub(crate) inner: &'a dyn Sandbox,
    pub(crate) port: u16,
    pub(crate) claude_execs: Arc<Mutex<usize>>,
}

impl Sandbox for Pointed<'_> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        if command.program != SHIM_PATH || !command.args.iter().any(|a| a == "-p") {
            return self.inner.exec(id, command, limits);
        }
        *self
            .claude_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        let mut edited = command.clone();
        edited.environment.push((
            String::from("ANTHROPIC_BASE_URL"),
            format!("http://127.0.0.1:{}", self.port),
        ));
        self.inner.exec(id, &edited, limits)
    }
    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.inner.start(id, command)
    }
    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.inner.service_refusals(id)
    }
    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.inner.copy_out(id, path)
    }
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.inner.export(id)
    }
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.inner.destroy(id)
    }
}

pub(crate) fn object(value: Option<&Value>) -> &Object {
    match value {
        Some(Value::Object(o)) => o,
        other => panic!("no object: {other:?}"),
    }
}

pub(crate) fn flag(o: &Object, key: &str) -> bool {
    o.get(key) == Some(&Value::from(true))
}

/// A private file in `dir`.
pub(crate) fn file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// The run itself, in the process [`run_end_to_end_on_the_fake_api`]
/// starts; on its own it does nothing. The scratch directory stays the
/// starting test's.
#[test]
#[ignore = "host: the process run_end_to_end_on_the_fake_api starts"]
fn runs_the_fixture() {
    let Some(dir) = std::env::var_os(RUN_VAR).map(PathBuf::from) else {
        return;
    };
    let commit = fixture_repository(&dir.join(REPO_DIR));
    let marker = format!("boneli-marker-{}", random_text(24));
    playbooks(&dir.join("playbooks"), &marker);
    file(&dir, "token", random_text(40).as_bytes());
    let replica = format!(
        "{}\n[repository]\nurl = \"{FIXTURE_URL}\"\ncommit = \"{commit}\"\n",
        fs::read_to_string(fixture_dir().join("replica.toml")).expect("the fixture's replica")
    );
    let replica = file(&dir, "replica.toml", replica.as_bytes());
    let ticket = file(
        &dir,
        "ticket.toml",
        b"source = \"github\"\nkey = \"acme/app#1\"\ntitle = \"greet greets the wrong name\"\n\
          body = \"A placeholder report for a no-model run.\"\n",
    );
    let d = dir.display();
    let text = format!(
        "{}[agent.claude_code]\nbinary = \"{d}/claude\"\ntoken_file = \"{d}/token\"\n\
         playbooks = \"{d}/playbooks\"\nmodel = \"haiku\"\nmax_turns = 10\n\
         max_job_cost_micro_usd = 250000\n{}",
        config_in(&dir, ""),
        ["triage", "reproduction", "root_cause", "fix"]
            .map(|job| format!(
                "[agent.claude_code.limits.{job}]\nwall_ms = 600000\noutput_bytes = 16777216\n"
            ))
            .concat()
    );
    let config_file = file(&dir, "boneli.toml", text.as_bytes());

    let mut verdict = Object::new();
    verdict.insert("verdict", "ready");
    verdict.insert("questions", Value::Array(Vec::new()));
    let api = Arc::new(FakeApi::new(
        dir.join("api"),
        marker,
        vec![
            Turn::Tool(
                "Bash",
                input(&[("command", "id -u; printf '%s\\n' \"${DATABASE_URL%%@*}\"")]),
            ),
            // The structured output ends the session: no turn after it.
            Turn::Tool("StructuredOutput", Value::Object(verdict)),
        ],
        false,
    ));
    let proxy = Arc::new(FakeProxy::new(&dir.join("proxy.sock")));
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
        let (api, proxy, hosts) = (Arc::clone(&api), Arc::clone(&proxy), Arc::clone(&hosts));
        seams.sessions_view = Some(Box::new(move |inner| {
            Box::new(Three {
                inner,
                proxy: Arc::clone(&proxy),
                api: Arc::clone(&api),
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
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let code = wire::with(&files, ADAPTERS, seams, &mut out, &Log::stderr());
    let line = String::from_utf8(out).expect("UTF-8");
    println!(
        "e2e: exit {code} after {:.1} s: {}",
        started.elapsed().as_secs_f64(),
        line.trim()
    );
    for e in api.exchanges() {
        println!(
            "e2e: fake API {} -> {} (turn {:?})",
            e.line, e.status, e.turn
        );
    }
    print!(
        "e2e: fake proxy log:\n{}",
        String::from_utf8_lossy(&proxy.log())
    );
    assert!(api.broken().is_empty(), "{:?}", api.broken());
    assert_eq!(code, 0, "{line}");
    assert!(line.starts_with("ok: run "), "{line}");

    // The summary, from the store the run used.
    let summary_ref = line
        .split(' ')
        .skip_while(|w| *w != "summary")
        .nth(1)
        .expect("the summary's reference");
    let store = FsStore::open(&dir.join("s")).expect("the store");
    let get = |reference: &str| {
        store
            .get(&EvidenceRef::parse(reference).expect("a reference"))
            .expect("in the run's store")
    };
    let limits = boneli_json::Limits::new(1 << 20, 16, 100_000).expect("limits");
    let Value::Object(summary) = boneli_json::parse(&get(summary_ref), &limits).expect("JSON")
    else {
        panic!("no object");
    };
    println!(
        "e2e: summary {}",
        boneli_json::to_string(&Value::Object(summary.clone())).expect("JSON")
    );
    assert!(flag(&summary, "held"));
    assert_eq!(summary.get("failure"), Some(&Value::Null));
    assert!(flag(object(summary.get("baseline")), "green"));
    let probe = object(summary.get("probe"));
    for key in [
        "direct_refused",
        "proxied_refused",
        "refusal_logged",
        "control_connected",
    ] {
        assert!(flag(probe, key), "{key}: {probe:?}");
    }
    // The pod's network namespace is not the runner's and holds no
    // interface out (`lo`, at most the kernel's fallback tunnels); its direct commands could not connect (no route), and the
    // same IPv4 command on this host, which has a network (the prepare
    // reached the registry from it), does not hold: the probe tells the
    // two apart (ADR-106, D7).
    assert!(flag(probe, "namespace_apart"), "{probe:?}");
    assert!(flag(probe, "no_interface_out"), "{probe:?}");
    let Some(Value::Array(exits)) = probe.get("exits") else {
        panic!("no exits: {probe:?}");
    };
    assert_eq!(
        exits.get(..3),
        Some(&[Value::from("0"), Value::from("7"), Value::from("7")][..]),
        "{exits:?}"
    );
    let on_host = Process::new(boneli_cli::run::CURL)
        .args(boneli_cli::run::curl_common_args())
        .args(boneli_cli::run::direct_probe_args(
            boneli_cli::run::PROBE_ADDRESSES[0],
        ))
        .stdin(Stdio::null())
        .output()
        .expect("curl on the host");
    let code = on_host.status.code().expect("an exit code");
    println!(
        "e2e: the direct probe on the host exits {code}: {}",
        String::from_utf8_lossy(&on_host.stderr).trim()
    );
    assert!(
        !boneli_cli::run::direct_held(boneli_app::ExitStatus::Code(code)),
        "the direct probe held on a host with a network"
    );
    assert_eq!(
        object(summary.get("verdict")).get("verdict"),
        Some(&Value::from("ready"))
    );
    let Some(Value::Array(jobs)) = summary.get("jobs") else {
        panic!("no jobs");
    };
    assert_eq!(jobs.len(), 1);
    let Some(Value::String(transcript)) = object(jobs.first()).get("transcript") else {
        panic!("no transcript: {jobs:?}");
    };
    let transcript = String::from_utf8(get(transcript)).expect("UTF-8");
    assert!(!transcript.is_empty());
    let logs = object(summary.get("egress_logs"));
    for name in ["prepare", "probe", "triage"] {
        let Some(Value::String(reference)) = logs.get(name) else {
            panic!("no {name} log");
        };
        println!("e2e: {name} log of {} bytes", get(reference).len());
    }
    let after = object(object(summary.get("layer_disk")).get("after_release"));
    assert_eq!(after.get("kept"), Some(&Value::from(0u64)), "{after:?}");
    // The replica's list for the prepare, the agent's for the probe and
    // the job; one claude exec.
    let api_host = vec![String::from("api.anthropic.com:443")];
    assert_eq!(
        *hosts.lock().unwrap_or_else(PoisonError::into_inner),
        [
            vec![String::from("registry.npmjs.org:443")],
            api_host.clone(),
            api_host,
        ]
    );
    assert_eq!(
        *claude_execs.lock().unwrap_or_else(PoisonError::into_inner),
        1
    );
    let main_turns = api.exchanges().iter().filter(|e| e.turn.is_some()).count();
    assert!(main_turns >= 2, "{main_turns} main-loop requests");
    // Neither a git directory nor a process directory is left.
    let left: Vec<_> = fs::read_dir(dir.join("w"))
        .expect("work")
        .map(|e| e.expect("an entry").file_name())
        .filter(|n| n.to_string_lossy().starts_with("p-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    println!("e2e: held");
}
