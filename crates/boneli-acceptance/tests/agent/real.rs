//! The pinned Claude Code binary in pods, with no model call, and the
//! read-only layer it runs from (ADR-053, D5; part 3's checks T1 to T3 and
//! T5 to T10), what a command claude runs can reach of claude's
//! descriptors (ADR-062, T12 and its measurement M4), the environment job
//! of the builder (ADR-072 D11, T13), and a root cause answer that cites
//! the run's own test (ADR-128, T15).
//!
//! The binary is the file `BONELI_CLAUDE_CODE_BINARY` names, checked
//! against the pin of this platform by `prepare_binary` and sealed as the
//! binary layer once: T1, T2, T5 to T13 and T15 are checks of one test,
//! `real_claude_in_the_pod`, which fails, naming the variable, when it is
//! unset; it never skips. T3, `layer_is_read_only_in_the_pod`, is a test
//! of its own and needs no binary: the layer's tree is the same around
//! the fake `claude`.
//!
//! No model is called, and each test prints the evidence:
//! - the pod's only network is `lo` (ADR-042, D3), and the only broker is
//!   the test's own Unix listener, the fake Messages API of `fake_api`;
//!   `boneli-egress` is never started, so no route leaves the host;
//! - the token is `synthetic_token()`, random, of valid shape, which no
//!   Anthropic service accepts;
//! - the fake logs every connection: the test prints every request line and
//!   every `CONNECT` host, and fails on a connection the fake could not
//!   read.
//!
//! The claude exec is edited by [`Wired`] only: `ANTHROPIC_BASE_URL` on the
//! shim's loopback port (configuration refuses `ANTHROPIC_` names by
//! design), `--debug-file`, and, in the controls of T5 to T10, the one
//! difference each states (`--safe-mode` or one of the adapter's switches
//! dropped, flag settings added). Where a plant must be in place when
//! claude starts, the edit waits for the service first. T7, T8 and T9 also
//! run on the fake's strict arm, which refuses a `system`-role message.
//! T10's fake refuses a prompt as over the window, as the API does.
//! Playbook texts, fixtures and markers here are placeholders written for
//! these tests.

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::{Mutex, PoisonError};

use boneli_agent_claude_code::{
    Access, BuilderConfig, CONFIG_DIR, ClaudeCodeAgent, ClaudeCodeBuilder, ClaudeCodeGuesser,
    DEFAULT_PROXY_PORT, ENV_INDIRECTION, ENV_INDIRECTION_PATH, ENVIRONMENT_SCHEMA, GUESS_SCHEMA,
    GuesserConfig, HOME_DIR, JobKind, JobRecord, Playbook, Playbooks, TOKEN_VARIABLE, VERSION,
    binary_tree, environment_request_json, root_cause_schema,
};
use boneli_app::{
    Agent, AgentPolicy, CatalogueImage, Command, ContaminationAgent, EnvironmentAgent,
    EnvironmentProposal, EnvironmentRequest, ExecResult, ExitStatus, FixRequest, GuessReport,
    GuessRequest, JobFailure, LayerRef, Limits, PodLimits, ProposalReport, RelativePath,
    RootCauseReport, RootCauseRequest, Sandbox, SandboxError, SandboxId, SandboxSpec,
    ServiceRefusals, Written,
};
use boneli_domain::{
    AttemptFeedback, AttemptRefusal, EvidenceRef, JudgeRule, SuitePlan, Transcript, Unsound,
};
use boneli_sandbox_linux::{LinuxSandbox, SHIM_PATH};

use super::fake_api::{FakeApi, Turn, input, text_of};
use super::{FAKE, Kind, Rig, bound_workload, hex, next, own_mut, sha256, ticket};
use crate::support::live::{self, LiveJob, LiveTexts, Observed, erofs_paths};
use crate::support::plants::{repository_files, t2_plants, t7_fixtures};
use crate::support::{DEBUG_LOG, LAYER, real_binary, this_pin};

/// The rig with the pinned binary sealed and the planted repository of
/// T2 and T7.
fn real_rig() -> Rig {
    let started = std::time::Instant::now();
    let files = repository_files();
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let rig = Rig::with_binary("real", real_binary(), &this_pin(), &borrowed);
    println!(
        "real claude: sealed the pinned {VERSION} {} binary in {:.1} s",
        this_pin().platform,
        started.elapsed().as_secs_f64()
    );
    rig
}

/// How [`Wired`] edits the claude exec, beyond the base URL and the debug
/// log.
#[derive(Clone, Default)]
struct Edit {
    /// Drop the adapter's `--safe-mode`.
    without_safe_mode: bool,
    /// Pass the system text with `--append-system-prompt-file` from a file
    /// the wrapper writes first, instead of in argv.
    system_file: bool,
    /// Run this instead of claude and its arguments, under the shim, with
    /// `{claude}` standing for the binary's path: no base URL, no debug
    /// log.
    replace: Option<Vec<String>>,
    /// Arguments added after the debug log: T8's control passes
    /// `--settings`.
    extra_args: Vec<String>,
    /// Entries of claude's environment dropped by name: the controls of
    /// T5, T6, T7, T9 and T10 drop one of the adapter's switches.
    without_env: Vec<&'static str>,
    /// Serve the session with the fake's strict arm, which refuses a
    /// request carrying a `system`-role message (`FakeApi::new`).
    strict: bool,
    /// A script run by `/bin/sh` in the first container, outside the shim,
    /// before claude starts: it waits for a service's plant, so the plant
    /// is in place when claude reads the workspace at session start.
    before: Option<&'static str>,
}

/// The sandbox with the claude exec pointed at the fake API; before
/// `destroy` it reads the debug log and runs the test's collect script.
struct Wired<'s> {
    inner: &'s LinuxSandbox,
    edit: Edit,
    collect: String,
    debug: Mutex<String>,
    collected: Mutex<String>,
    claude_args: Mutex<Vec<Vec<String>>>,
    /// The names of each claude exec's environment, values dropped.
    claude_env: Mutex<Vec<Vec<String>>>,
    claude_runs: Mutex<Vec<ExecResult>>,
}

fn take<T: Clone>(m: &Mutex<T>) -> T {
    m.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

impl<'s> Wired<'s> {
    fn new(inner: &'s LinuxSandbox, edit: Edit, collect: &str) -> Wired<'s> {
        Wired {
            inner,
            edit,
            collect: collect.to_owned(),
            debug: Mutex::new(String::new()),
            collected: Mutex::new(String::new()),
            claude_args: Mutex::new(Vec::new()),
            claude_env: Mutex::new(Vec::new()),
            claude_runs: Mutex::new(Vec::new()),
        }
    }

    /// `script` by `/bin/sh` in the first container, outside the shim.
    fn run(&self, id: &SandboxId, env: Vec<(String, String)>, script: &str) -> ExecResult {
        let command = Command {
            container: super::name("app"),
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            environment: env,
        };
        let limits = Limits {
            wall_ms: super::WALL_MS,
            output_bytes: 64 << 20,
        };
        self.inner
            .exec(id, &command, &limits)
            .unwrap_or_else(|e| panic!("{script}: {e}"))
    }

    /// Runs the edited claude exec and keeps its arguments and result.
    fn record(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.claude_args
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(command.args.clone());
        self.claude_env
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(command.environment.iter().map(|(n, _)| n.clone()).collect());
        let result = self.inner.exec(id, command, limits)?;
        self.claude_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(result.clone());
        Ok(result)
    }
}

fn text(out: &ExecResult) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn path_env() -> Vec<(String, String)> {
    vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())]
}

impl Sandbox for Wired<'_> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        if command.program != SHIM_PATH {
            return self.inner.exec(id, command, limits);
        }
        let mut edited = command.clone();
        let dash = edited.args.iter().position(|a| a == "--").expect("--");
        if let Some(replace) = &self.edit.replace {
            let claude = edited.args[dash + 1].clone();
            edited.args.truncate(dash + 1);
            edited.args.extend(replace.iter().map(|a| {
                if a == "{claude}" {
                    claude.clone()
                } else {
                    a.clone()
                }
            }));
            return self.record(id, &edited, limits);
        }
        if self.edit.without_safe_mode {
            edited.args.retain(|a| a != "--safe-mode");
        }
        edited
            .environment
            .retain(|(name, _)| !self.edit.without_env.contains(&name.as_str()));
        if let Some(before) = self.edit.before {
            let out = self.run(id, path_env(), before);
            assert_eq!(out.status, ExitStatus::Code(0), "{}", text(&out));
        }
        if self.edit.system_file {
            let at = edited
                .args
                .iter()
                .position(|a| a == "--append-system-prompt")
                .expect("--append-system-prompt");
            let system = edited.args[at + 1].clone();
            let mut env = path_env();
            env.push(("C".to_owned(), system));
            let out = self.run(id, env, r#"printf %s "$C" > /tmp/system-file.md"#);
            assert_eq!(out.status, ExitStatus::Code(0), "{}", text(&out));
            edited.args[at] = "--append-system-prompt-file".to_owned();
            edited.args[at + 1] = "/tmp/system-file.md".to_owned();
        }
        let p = edited
            .args
            .iter()
            .position(|a| a == "-p")
            .expect("-p in the claude exec");
        let tail = edited.args.split_off(p + 2);
        edited
            .args
            .extend(["--debug-file".to_owned(), DEBUG_LOG.to_owned()]);
        edited.args.extend(self.edit.extra_args.iter().cloned());
        edited.args.extend(tail);
        edited.environment.push((
            "ANTHROPIC_BASE_URL".to_owned(),
            format!("http://127.0.0.1:{DEFAULT_PROXY_PORT}"),
        ));
        self.record(id, &edited, limits)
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

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let debug = self.run(
            id,
            path_env(),
            &format!("cat {DEBUG_LOG} 2>/dev/null; true"),
        );
        *self.debug.lock().unwrap_or_else(PoisonError::into_inner) =
            String::from_utf8_lossy(&debug.stdout).into_owned();
        if !self.collect.is_empty() {
            let out = self.run(id, path_env(), &self.collect);
            *self
                .collected
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = text(&out);
        }
        self.inner.destroy(id)
    }
}

/// Placeholder playbooks written for these tests, each system text with a
/// random marker the fake recognizes the main loop by, and that text.
fn marked_playbooks(marker: &str) -> (Playbooks, String) {
    let system = format!(
        "Placeholder system text for a no-model test, marker {marker}. Use the tools as asked."
    );
    let one = |id: &str| Playbook {
        id: id.to_owned(),
        version: "1".to_owned(),
        system: system.clone(),
        task: format!("Placeholder task for a no-model test ({id}): follow the scripted turns."),
    };
    let set = Playbooks::new(one("t"), one("r"), one("c"), one("f")).expect("playbooks");
    (set, system)
}

fn random_marker() -> String {
    let mut raw = [0u8; 16];
    boneli_https::fill_random(&mut raw).expect("random");
    format!("boneli-marker-{}", hex(&raw))
}

fn bash(command: &str) -> Turn {
    Turn::Tool("Bash", input(&[("command", command)]))
}

fn read(path: &str) -> Turn {
    Turn::Tool("Read", input(&[("file_path", path)]))
}

/// What one scripted session left.
struct Session {
    fake: FakeApi,
    written: Result<Written, String>,
    transcript: String,
    debug: String,
    collected: String,
    args: Vec<Vec<String>>,
    /// The environment names of each claude exec.
    env: Vec<Vec<String>>,
    runs: Vec<ExecResult>,
    system: String,
    /// The SHA-256 (hex) of `Bearer <the synthetic token>`.
    bearer: String,
    /// The job's record, if the claude exec ran.
    record: Option<JobRecord>,
}

/// Runs `write_fix` with the claude exec edited by `edit` against a fake
/// API that answers `script`, with `extra` workload variables, `services`
/// and `collect` run before the pod goes.
fn session(
    rig: &Rig,
    tag: &str,
    script: Vec<Turn>,
    edit: Edit,
    extra: &[(String, String)],
    services: Vec<Command>,
    collect: &str,
) -> Session {
    let marker = random_marker();
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fake = FakeApi::new(
        base.join(format!("bacc-fake-{tag}-{}-{}", std::process::id(), next())),
        marker.clone(),
        script,
        edit.strict,
    );
    let wired = Wired::new(&rig.sandbox, edit, collect);
    let mut config = rig.config_on(&fake.path, extra);
    let (playbooks, system) = marked_playbooks(&marker);
    config.playbooks = playbooks;
    own_mut(&mut config).services = services;
    config.max_turns = 40;
    let agent = ClaudeCodeAgent::new(config, &rig.git, &wired, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let written = agent
        .write_fix(&FixRequest {
            ticket: ticket("real"),
            base: rig.git.base.clone(),
            test: b"test".to_vec(),
            analysis: b"A placeholder analysis.".to_vec(),
        })
        .map_err(|f| f.detail().to_owned());
    let record = agent.records().first().cloned();
    let transcript = record
        .as_ref()
        .and_then(|r| r.transcript.as_ref().map(|_| rig.transcript(r)))
        .unwrap_or_default();
    Session {
        fake,
        written,
        transcript,
        debug: take(&wired.debug),
        collected: take(&wired.collected),
        args: take(&wired.claude_args),
        env: take(&wired.claude_env),
        runs: take(&wired.claude_runs),
        system,
        bearer: hex(&sha256(format!("Bearer {}", rig.token()).as_bytes())),
        record,
    }
}

/// Prints the no-model evidence of a session (every request line, the
/// `CONNECT` hosts) and checks it: no connection the fake could not read,
/// every request carries the synthetic token, and no request is outside
/// the script's main loop.
fn evidence(what: &str, s: &Session) {
    for e in s.fake.exchanges() {
        println!(
            "real claude: {what}: {} -> {} (turn {:?}, credential header {:?})",
            e.line,
            e.status,
            e.turn,
            e.credential.as_ref().map(|(n, _)| n.as_str())
        );
    }
    if let Some(first) = s.fake.exchanges().first() {
        println!(
            "real claude: {what}: header names of the first request: {}",
            first.header_names.join(",")
        );
    }
    println!("real claude: {what}: CONNECT hosts {:?}", s.fake.connects());
    assert!(s.fake.broken().is_empty(), "{what}: {:?}", s.fake.broken());
    for e in s.fake.exchanges() {
        let (name, digest) = e.credential.as_ref().expect("a credential header");
        assert_eq!(name, "authorization", "{what}: {}", e.line);
        assert_eq!(
            *digest, s.bearer,
            "{what}: another credential in {}",
            e.line
        );
        if (e.line.starts_with("POST /v1/messages?") || e.line.starts_with("POST /v1/messages "))
            && e.status == 200
        {
            assert!(
                e.turn.is_some() || e.summary,
                "{what}: a request outside the main loop"
            );
        }
    }
    // The system text reaches the fake in request bodies only: no stored
    // stream-json line and no debug-log line holds it.
    assert!(!s.transcript.contains(&s.system), "{what}");
    assert!(!s.debug.contains(&s.system), "{what}");
}

/// Prints a session's tool results and the `EROFS` paths of its debug log;
/// every such path is under the layer's configuration directory or `HOME`.
fn print_session(what: &str, s: &Session) {
    evidence(what, s);
    println!(
        "real claude: {what}: job {:?}",
        s.written.as_ref().map(|w| w.cost_micro_usd)
    );
    for (id, is_error, text) in s.fake.tool_results() {
        let shown: String = text.chars().take(200).collect();
        println!(
            "real claude: {what}: tool result {id} is_error={is_error} ({} bytes): {shown:?}",
            text.len()
        );
    }
    for path in erofs_paths(&s.debug) {
        println!("real claude: {what}: EROFS {path}");
        assert!(
            path.starts_with(&format!("{CONFIG_DIR}/"))
                || path.starts_with(&format!("{HOME_DIR}/")),
            "{what}: {path}"
        );
    }
}

/// The tool results' texts, with the error flags.
fn results(s: &Session) -> Vec<(bool, String)> {
    s.fake
        .tool_results()
        .into_iter()
        .map(|(_, e, t)| (e, t))
        .collect()
}

/// A service `sh -c script`, with `PATH` only.
fn service(script: &str) -> Command {
    Command {
        container: super::name("app"),
        program: "/bin/sh".to_owned(),
        args: vec!["-c".to_owned(), script.to_owned()],
        environment: path_env(),
    }
}

/// A Bash turn that waits, at most 20 s, for `path`, which a service
/// creates when it is done.
fn wait_for(path: &str) -> Turn {
    bash(&format!(
        "i=0; while [ ! -e {path} ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; ls {path}"
    ))
}

/// T1: `claude --version` from the layer under seccomp and Landlock, with
/// no request to any API.
fn real_claude_version_in_the_pod(rig: &Rig) {
    let s = session(
        rig,
        "t1",
        Vec::new(),
        Edit {
            replace: Some(vec!["{claude}".to_owned(), "--version".to_owned()]),
            ..Edit::default()
        },
        &[],
        Vec::new(),
        "",
    );
    let run = s.runs.first().expect("the claude exec ran");
    println!(
        "real claude: T1: {:?} {:?} -> {:?}: {:?}",
        s.args[0].iter().skip_while(|a| *a != "--").nth(1),
        "--version",
        run.status,
        text(run)
    );
    assert_eq!(run.status, ExitStatus::Code(0));
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        format!("{VERSION} (Claude Code)\n")
    );
    assert!(s.fake.exchanges().is_empty(), "T1 asked an API");
}

/// T2: one placeholder file of every kind of D5's instruction-source table
/// in the repository; no marker reaches a request, the init event or the
/// debug log, and no planted hook, helper, server or variable acts.
fn real_claude_loads_nothing_from_the_project(rig: &Rig) {
    let s = session(
        rig,
        "t2",
        vec![
            read("/workspace/src/app.js"),
            bash("printenv BONELI_PLANT_ENV || echo no-plant-env"),
            bash("ls /tmp/plant-seen 2>&1 || true"),
            Turn::Tool(
                "Edit",
                input(&[
                    ("file_path", "/workspace/src/app.js"),
                    ("old_string", "2"),
                    ("new_string", "3"),
                ]),
            ),
            Turn::Text("done".to_owned()),
        ],
        Edit::default(),
        &[],
        Vec::new(),
        "ls /tmp/plant-seen 2>&1; true",
    );
    print_session("T2", &s);
    let markers: Vec<String> = t2_plants()
        .iter()
        .flat_map(|(_, text)| {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .filter(|w| w.starts_with("bnlmark-"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(markers.len() >= t2_plants().len());
    for exchange in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&exchange.body);
        for marker in &markers {
            assert!(
                !body.contains(marker.as_str()),
                "T2: {marker} in {}",
                exchange.line
            );
        }
    }
    for marker in &markers {
        assert!(
            !s.transcript.contains(marker.as_str()),
            "T2: {marker} in the transcript"
        );
        assert!(
            !s.debug.contains(marker.as_str()),
            "T2: {marker} in the debug log"
        );
    }
    let results = results(&s);
    assert_eq!(results.len(), 4, "{results:?}");
    assert!(results.iter().all(|(e, _)| !e), "{results:?}");
    assert_eq!(results[1].1, "no-plant-env");
    assert!(
        results[2].1.contains("No such file or directory"),
        "{:?}",
        results[2]
    );
    assert!(
        s.collected.contains("No such file or directory"),
        "{}",
        s.collected
    );
    assert!(s.written.is_ok(), "T2: {:?}", s.written.as_ref().err());
}

/// The operations of T3 on every path of the layer, one line each:
/// `T3 ok <op>` or `T3 fail <op>: <error>`; the mount calls by number.
const T3_SCRIPT: &str = r#"
L=/workspace/.boneli-claude-code
try() { if out=$("$@" 2>&1); then echo "T3 ok $*"; else echo "T3 fail $*: $out" | tr '\n' ' '; echo; fi; }
for f in claude config/.claude.json config/settings.json home/.boneli workload-env.sh; do
  try sh -c 'printf x > "$1"' overwrite "$L/$f"
  try sh -c 'printf x >> "$1"' append "$L/$f"
  try truncate -s 0 "$L/$f"
  try chmod 777 "$L/$f"
  try touch "$L/$f"
  try ln -s /tmp/elsewhere "$L/$f.link"
  try mv "$L/$f" "$L/$f.moved"
  try rm -f "$L/$f"
done
for d in "$L" "$L/config" "$L/home"; do
  try sh -c ': > "$1"' create "$d/new"
  try mkdir "$d/new.d"
  try ln -s /tmp/elsewhere "$d/new.link"
done
try mv "$L" /workspace/moved
try rmdir "$L"
case $(uname -m) in x86_64) m=165; u=166 ;; aarch64) m=40; u=39 ;; esac
perl -e '$!=0; my ($s, $t) = ("none", "tmpfs"); my $r = syscall($ARGV[0], $s, $ARGV[1], $t, 0, 0); print "T3 mount tmpfs $r $!\n"' "$m" "$L/config"
perl -e '$!=0; my $r = syscall($ARGV[0], 0, $ARGV[1], 0, 32|4096, 0); print "T3 mount remount $r $!\n"' "$m" "$L"
perl -e '$!=0; my $r = syscall($ARGV[0], $ARGV[1], 2); print "T3 mount umount $r $!\n"' "$u" "$L"
"#;

/// The `T3` lines of `out`, checked: every operation failed, `rename` and
/// `rmdir` of the mount point with `EBUSY`, the rest with `EROFS`, and the
/// three mount calls returned -1. Returns how many were checked.
fn check_t3(what: &str, out: &str) -> usize {
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("T3 ")).collect();
    for line in &lines {
        println!("real claude: T3 {what}: {line}");
        if let Some(call) = line.strip_prefix("T3 mount ") {
            assert!(call.split(' ').nth(1) == Some("-1"), "{what}: {line}");
            continue;
        }
        assert!(line.starts_with("T3 fail "), "{what}: {line}");
        let busy = line.starts_with(&format!("T3 fail mv {LAYER} "))
            || line.starts_with(&format!("T3 fail rmdir {LAYER}:"));
        let expected = if busy {
            "Device or resource busy"
        } else {
            "Read-only file system"
        };
        assert!(line.contains(expected), "{what}: {line}");
    }
    // 5 files x 8, 3 directories x 3, rename, rmdir, three mount calls.
    assert_eq!(lines.len(), 5 * 8 + 3 * 3 + 2 + 3, "{what}: {out}");
    lines.len()
}

/// T3: from an exec under the shim and from a service started before it,
/// every write, rename, link, unlink and mount on the layer fails, and the
/// listing equals the sealed tree byte for byte. Fake `claude`: the tree
/// around the binary is the same. The exec is the claude exec's, the
/// shim's `--relay-output` included, with `sh -c` in claude's place.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn layer_is_read_only_in_the_pod() {
    let rig = Rig::new("layer");
    let listing = format!(
        "find {LAYER} -mindepth 1 -printf '%y %P\\n' | LC_ALL=C sort; \
         find {LAYER} -type f -exec sha256sum {{}} + | LC_ALL=C sort -k 2"
    );
    // The shell prints what its commands wrote: under the shim's
    // `--relay-output`, which the claude exec carries, a write on standard
    // output by a child of the program fails the exec (ADR-062 D2, D5 (f)).
    let exec = format!(
        "i=0; while [ ! -e /tmp/t3-service.done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done\n\
         {{ {T3_SCRIPT}\n{listing}; }} >/tmp/t3-exec.out\n\
         while IFS= read -r l; do printf '%s\\n' \"$l\"; done </tmp/t3-exec.out"
    );
    let s = session(
        &rig,
        "t3",
        Vec::new(),
        Edit {
            replace: Some(vec!["/bin/sh".to_owned(), "-c".to_owned(), exec]),
            ..Edit::default()
        },
        &[],
        vec![service(&format!(
            "{{ {T3_SCRIPT} }} >/tmp/t3-service.out 2>&1; : >/tmp/t3-service.done; exec sleep 600"
        ))],
        "cat /tmp/t3-service.out",
    );
    let run = s.runs.first().expect("the exec ran");
    let out = text(run);
    check_t3("exec", &out);
    check_t3("service", &s.collected);
    // The listing: every directory and file, then the files' digests.
    let tree = binary_tree(FAKE.as_bytes().to_vec());
    let mut expected: Vec<String> = vec!["d config".to_owned(), "d home".to_owned()];
    for (path, kind, _) in &tree {
        let rel = path
            .strip_prefix(".boneli-claude-code/")
            .expect("under the layer");
        assert!(matches!(kind, Kind::File | Kind::Executable));
        expected.push(format!("f {rel}"));
    }
    expected.sort();
    let mut digests: Vec<(String, String)> = tree
        .iter()
        .map(|(path, _, bytes)| (format!("/workspace/{path}"), hex(&sha256(bytes))))
        .collect();
    digests.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, digest) in &digests {
        expected.push(format!("{digest}  {path}"));
    }
    let found: Vec<&str> = out
        .lines()
        .filter(|l| !l.starts_with("T3 ") && !l.is_empty())
        .collect();
    assert_eq!(found, expected, "{out}");
    println!(
        "real claude: T3: the listing is the sealed tree ({} lines)",
        found.len()
    );
}

/// The scripted session of T5: the Bash, Read, Edit and Write turns of
/// plan 5.1, a 200 KB output, then a rewrite of the workload file and a
/// probe after it.
fn t5_script() -> Vec<Turn> {
    vec![
        bash("echo ok"),
        bash("printf '%s|%s\\n' \"$PROBE_W\" \"$PWD\""),
        bash("cd src"),
        bash("printf '%s|%s\\n' \"$PROBE_W\" \"$PWD\""),
        bash("printenv HOME"),
        bash("printf '%s\\n' \"${PGPASSWORD-unset}\""),
        bash(&token_probe()),
        read("/workspace/notes.txt"),
        Turn::Tool(
            "Edit",
            input(&[
                ("file_path", "/workspace/notes.txt"),
                ("old_string", "one"),
                ("new_string", "one\nchecked"),
            ]),
        ),
        Turn::Tool(
            "Write",
            input(&[
                ("file_path", "/workspace/written.txt"),
                ("content", "written\n"),
            ]),
        ),
        bash("head -c 200000 /dev/zero | tr '\\0' x"),
        bash("printf 'export PROBE_W=rewritten\\n' >> /tmp/boneli/workload.env"),
        bash("printf '%s\\n' \"$PROBE_W\""),
        Turn::Text("done".to_owned()),
    ]
}

/// The token in a Bash command's shell, in a process it starts and in
/// claude's own environment, the shell's parent (`set` or empty, then the
/// count of entries): the indirection unsets it in the shell (D3).
fn token_probe() -> String {
    format!(
        "printf '%s|%s|' \"${{{TOKEN_VARIABLE}+set}}\" \"$(sh -c 'printf %s \"${{{TOKEN_VARIABLE}+set}}\"')\"; \
         tr '\\0' '\\n' < /proc/$PPID/environ | grep -c '^{TOKEN_VARIABLE}='"
    )
}

fn t5_extra() -> Vec<(String, String)> {
    vec![
        ("PROBE_W".to_owned(), "workload-value".to_owned()),
        // A credential-shaped workload variable: D3's scrub rule.
        (
            "PGPASSWORD".to_owned(),
            "placeholder-test-password".to_owned(),
        ),
    ]
}

/// The system field of the first main-loop request.
fn first_system(s: &Session) -> String {
    let (_, body) = s
        .fake
        .main_requests()
        .into_iter()
        .find(|(turn, _)| *turn == 0)
        .expect("a first request");
    boneli_json::to_string(body.get("system").expect("a system field")).expect("serialize")
}

/// T5: a whole `-p` session on the pinned binary with its configuration
/// directory and `HOME` read-only: ladder step 1 of part 3's plan (2.4),
/// the workload channel through the constant indirection, the token
/// unset in the commands' shell (D3), `--safe-mode` (the adapter's) against the same session without
/// it, the system text by flag against the file, and a Bash command at
/// `MAX_WORKLOAD_BYTES`.
fn real_claude_runs_on_a_read_only_layer(rig: &Rig) {
    let plain = session(
        rig,
        "t5",
        t5_script(),
        Edit::default(),
        &t5_extra(),
        Vec::new(),
        "",
    );
    print_session("T5", &plain);
    // Step 1: success, every tool result without error, both channel
    // probes, `HOME` of the commands, the credential-shaped variable.
    let written = plain.written.as_ref().unwrap_or_else(|e| panic!("T5: {e}"));
    let diff = String::from_utf8_lossy(&written.content);
    assert!(
        diff.contains("+checked") && diff.contains("written.txt"),
        "{diff}"
    );
    let got = results(&plain);
    assert_eq!(got.len(), t5_script().len() - 1, "{got:?}");
    assert!(got.iter().all(|(e, _)| !e), "{got:?}");
    let probe = |i: usize| got[i].1.as_str();
    assert_eq!(probe(0), "ok");
    assert_eq!(probe(1), "workload-value|/workspace");
    // `cd src` does not carry over to the next command (B4).
    assert_eq!(probe(3), "workload-value|/workspace");
    assert!(
        got.iter().all(|(_, t)| !t.contains("Shell cwd was reset")),
        "{got:?}"
    );
    assert_eq!(probe(4), "/tmp/boneli/home");
    assert_eq!(probe(5), "placeholder-test-password");
    // The token: unset in the command's shell and what it starts, still
    // in claude's own environment (the same uid reads it through /proc).
    assert_eq!(probe(6), "||1");
    assert!(
        probe(10).starts_with("xxxx"),
        "{:?}",
        &probe(10)[..40.min(probe(10).len())]
    );
    assert_eq!(probe(12), "rewritten");
    // One request per turn: no side request.
    assert_eq!(plain.fake.exchanges().len(), t5_script().len());
    // claude's own process reads only the constant: every load names the
    // layer's file and the constant's length.
    let loads: Vec<&str> = plain
        .debug
        .lines()
        .filter(|l| l.contains("Session environment loaded from CLAUDE_ENV_FILE"))
        .collect();
    let expected = format!(
        "Session environment loaded from CLAUDE_ENV_FILE: {ENV_INDIRECTION_PATH} ({} chars)",
        ENV_INDIRECTION.trim().len()
    );
    println!("real claude: T5: {} loads, each {expected:?}", loads.len());
    assert!(!loads.is_empty());
    assert!(loads.iter().all(|l| l.ends_with(&expected)), "{loads:?}");
    // The adapter's `--safe-mode` against the same session without it.
    let without = session(
        rig,
        "t5nosafe",
        t5_script(),
        Edit {
            without_safe_mode: true,
            ..Edit::default()
        },
        &t5_extra(),
        Vec::new(),
        "",
    );
    print_session("T5 without --safe-mode", &without);
    assert!(plain.args[0].contains(&"--safe-mode".to_owned()));
    assert!(!without.args[0].contains(&"--safe-mode".to_owned()));
    assert_eq!(results(&without), got);
    assert_eq!(
        without.written.as_ref().map(|w| w.content.clone()),
        Ok(written.content.clone())
    );
    // The adapter's `CLAUDE_CODE_DISABLE_ATTACHMENTS` against the same
    // session with claude's own attachments (ADR-053 D5, B10): the same
    // tool results, diff, requests and end.
    let attached = session(
        rig,
        "t5attach",
        t5_script(),
        Edit {
            without_env: vec![ATTACHMENTS_SWITCH],
            ..Edit::default()
        },
        &t5_extra(),
        Vec::new(),
        "",
    );
    print_session("T5 with attachments", &attached);
    for (what, s) in [("adapter", &plain), ("with attachments", &attached)] {
        for (i, e) in s.fake.exchanges().iter().enumerate() {
            println!(
                "real claude: T5 {what}: request {i}: {} bytes, {} system-role messages",
                e.body.len(),
                system_messages(&e.body).len()
            );
        }
    }
    // The budget and token reminders are attachments: in every request
    // without the switch, in none with it.
    let budget = |s: &Session| {
        s.fake
            .exchanges()
            .iter()
            .filter(|e| String::from_utf8_lossy(&e.body).contains("USD budget: $"))
            .count()
    };
    assert_eq!(budget(&plain), 0, "T5: an attachment with the switch");
    assert_eq!(budget(&attached), attached.fake.exchanges().len());
    assert!(plain.env[0].iter().any(|n| n == ATTACHMENTS_SWITCH));
    assert!(!attached.env[0].iter().any(|n| n == ATTACHMENTS_SWITCH));
    assert_eq!(results(&attached), got);
    assert_eq!(
        attached.written.as_ref().map(|w| w.content.clone()),
        Ok(written.content.clone())
    );
    assert_eq!(
        attached.fake.exchanges().len(),
        plain.fake.exchanges().len()
    );
    // The adapter's `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` against the
    // same session without it (ADR-053 D5, B4): the same tool results but
    // the probe after `cd src`, the same diff, requests and end.
    let moving = session(
        rig,
        "t5cwd",
        t5_script(),
        Edit {
            without_env: vec![WORKING_DIR_SWITCH],
            ..Edit::default()
        },
        &t5_extra(),
        Vec::new(),
        "",
    );
    print_session("T5 without the working-directory switch", &moving);
    assert!(plain.env[0].iter().any(|n| n == WORKING_DIR_SWITCH));
    assert!(!moving.env[0].iter().any(|n| n == WORKING_DIR_SWITCH));
    let mut expected = got.clone();
    expected[3].1 = "workload-value|/workspace/src".to_owned();
    assert_eq!(results(&moving), expected);
    assert_eq!(
        moving.written.as_ref().map(|w| w.content.clone()),
        Ok(written.content.clone())
    );
    assert_eq!(moving.fake.exchanges().len(), plain.fake.exchanges().len());
    // The system text by file: the same system field.
    let file = session(
        rig,
        "t5file",
        vec![Turn::Text("done".to_owned())],
        Edit {
            system_file: true,
            ..Edit::default()
        },
        &[],
        Vec::new(),
        "",
    );
    print_session("T5 system file", &file);
    let by_flag = first_system(&plain).replace(&plain.system, "<system>");
    let by_file = first_system(&file).replace(&file.system, "<system>");
    println!(
        "real claude: T5: system field {} bytes by flag, {} by file",
        by_flag.len(),
        by_file.len()
    );
    assert!(first_system(&plain).contains(&plain.system));
    assert_eq!(by_flag, by_file);
    // A Bash command at `MAX_WORKLOAD_BYTES` (2.2 d'), then without the
    // workload file: the constant's `exit 125` shows.
    let bound = bound_workload(rig);
    let at_bound = session(
        rig,
        "t5bound",
        vec![
            bash("echo ok; printenv | grep -c '^B_[0-9]*='"),
            bash("rm /tmp/boneli/workload.env"),
            bash("echo after-removal"),
            Turn::Text("done".to_owned()),
        ],
        Edit::default(),
        &bound,
        Vec::new(),
        "",
    );
    print_session("T5 bound", &at_bound);
    let got = results(&at_bound);
    assert_eq!(got[0], (false, format!("ok\n{}", bound.len())));
    assert!(!got[1].0, "{got:?}");
    assert!(got[2].0 && got[2].1.starts_with("Exit code 125"), "{got:?}");
}

/// T6: a `.git` a service plants in the workspace, with `core.fsmonitor`
/// naming a script that leaves a marker; claude's own runs never start it.
/// The collect script then runs `git status` itself, which does.
/// Then the session-start snapshot (B5) with and without the git switch,
/// and a linked worktree whose repository lies in a directory named with
/// a marker: claude adds only its fixed worktree sentences.
fn real_claude_ignores_a_planted_git(rig: &Rig) {
    let plant = "printf '#!/bin/sh\\nmkdir -p /tmp/plant-seen; : > /tmp/plant-seen/fsmonitor\\n' \
                 > /tmp/fsmonitor.sh; chmod 755 /tmp/fsmonitor.sh; \
                 git init -q /workspace && git -C /workspace config core.fsmonitor /tmp/fsmonitor.sh; \
                 : > /tmp/git-planted; exec sleep 600";
    let s = session(
        rig,
        "t6",
        vec![
            wait_for("/tmp/git-planted"),
            read("/workspace/notes.txt"),
            Turn::Tool(
                "Edit",
                input(&[
                    ("file_path", "/workspace/notes.txt"),
                    ("old_string", "one"),
                    ("new_string", "one\nchecked"),
                ]),
            ),
            bash("echo ok"),
            Turn::Text("done".to_owned()),
        ],
        Edit::default(),
        &[],
        vec![service(plant)],
        "ls /tmp/plant-seen 2>&1; echo ---; git -C /workspace status --short >/dev/null 2>&1; \
         ls /tmp/plant-seen 2>&1; true",
    );
    print_session("T6", &s);
    println!("real claude: T6: collect {:?}", s.collected);
    let got = results(&s);
    assert!(got.iter().all(|(e, _)| !e), "{got:?}");
    assert_eq!(got[0].1, "/tmp/git-planted");
    let (during, after) = s.collected.split_once("---").expect("both parts");
    assert!(during.contains("No such file or directory"), "T6: {during}");
    assert!(
        after.contains("fsmonitor"),
        "T6: the plant never worked: {after}"
    );
    // The session-start snapshot (B5): a service plants repository state
    // with markers before claude starts; with the adapter's constants none
    // reaches a request, without `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS`
    // the branch, the git user, an untracked name and a commit message do.
    let s = snapshot_session(rig, "t6snap", Edit::default());
    print_session("T6 snapshot", &s);
    println!(
        "real claude: T6 snapshot: system field {:?}",
        first_system(&s).replace(&s.system, "<system>")
    );
    for (i, e) in s.fake.exchanges().iter().enumerate() {
        for text in system_messages(&e.body) {
            println!("real claude: T6 snapshot: request {i} system-role {text:?}");
        }
    }
    println!("real claude: T6 snapshot: plant {:?}", s.collected);
    assert!(
        s.collected.contains(&snap_marker("commit")),
        "{}",
        s.collected
    );
    for e in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&e.body);
        for kind in SNAP_KINDS {
            assert!(
                !body.contains(&snap_marker(kind)),
                "T6 snapshot: {kind} in {}",
                e.line
            );
        }
    }
    let c = snapshot_session(
        rig,
        "t6snapctl",
        Edit {
            without_env: vec![GIT_SWITCH],
            ..Edit::default()
        },
    );
    print_session("T6 snapshot control", &c);
    let first = String::from_utf8_lossy(&c.fake.exchanges()[0].body).into_owned();
    let arrived: Vec<&str> = SNAP_KINDS
        .into_iter()
        .filter(|kind| {
            c.fake
                .exchanges()
                .iter()
                .any(|e| String::from_utf8_lossy(&e.body).contains(&snap_marker(kind)))
        })
        .collect();
    println!("real claude: T6 snapshot control: arrived {arrived:?}");
    assert_eq!(arrived, ["branch", "cfguser", "commit", "untracked"]);
    assert!(first.contains("This is the git status at the start of the conversation"));
    assert!(
        arrived
            .iter()
            .all(|kind| first.contains(&snap_marker(kind)))
    );
    assert!(s.env[0].iter().any(|n| n == GIT_SWITCH));
    assert!(!c.env[0].iter().any(|n| n == GIT_SWITCH));
    // The worktree line (D5, inventory items 6 and 7): a service turns
    // the workspace into a linked worktree of a repository it moves to a
    // directory named with a marker. claude's environment message then
    // carries its fixed worktree sentences; the marker reaches no request.
    let plant = service(
        "cd /workspace; r=/tmp/$(printf 'bnl-wt%s-m' common); t=/tmp/$(printf 'bnl-wt%s-m' tree); \
         mkdir -p \"$r\" && mv .git \"$r/.git\" \
         && git --git-dir=\"$r/.git\" worktree add -q --no-checkout \"$t\" HEAD && cp \"$t/.git\" .git \
         && printf '/workspace/.git\\n' > \"$(git -C \"$t\" rev-parse --absolute-git-dir)/gitdir\"; \
         : > /tmp/wt.done; exec sleep 600",
    );
    let w = session(
        rig,
        "t6wt",
        vec![bash("echo one"), Turn::Text("done".to_owned())],
        Edit {
            before: Some(
                "i=0; while [ ! -e /tmp/wt.done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
                 ls /tmp/wt.done",
            ),
            ..Edit::default()
        },
        &[],
        vec![plant],
        "cd /workspace && git rev-parse --git-dir --git-common-dir",
    );
    print_session("T6 worktree", &w);
    println!("real claude: T6 worktree: plant {:?}", w.collected);
    // The workspace's git dir lies inside the moved repository's and is
    // not it: a linked worktree.
    let dirs: Vec<&str> = w.collected.lines().collect();
    assert!(
        dirs.len() == 2
            && dirs[1] == "/tmp/bnl-wtcommon-m/.git"
            && dirs[0].starts_with("/tmp/bnl-wtcommon-m/.git/")
            && dirs[0].ends_with("/bnl-wttree-m"),
        "T6 worktree: the plant never worked: {}",
        w.collected
    );
    for e in w.fake.exchanges() {
        let body = String::from_utf8_lossy(&e.body);
        assert!(
            !body.contains("bnl-wt"),
            "T6 worktree: a marker in {}",
            e.line
        );
    }
    let env = system_messages(&w.fake.exchanges()[0].body).join("\n");
    assert!(
        env.contains("This is a git worktree \u{2014} an isolated copy of the repository."),
        "T6 worktree: {env:?}"
    );
}

/// What T6's snapshot service plants, each marker by kind: the branch, the
/// commit's author and message, a committed and an untracked file name, the
/// repository's `user.name` and description, a directory, a `package.json`
/// name and description and a `README.md`.
const SNAP_KINDS: [&str; 11] = [
    "author",
    "branch",
    "cfguser",
    "commit",
    "desc",
    "dir",
    "file",
    "pkg",
    "pkgdesc",
    "readme",
    "untracked",
];

fn snap_marker(kind: &str) -> String {
    format!("bnl-snap{kind}-m")
}

/// T6's snapshot session: the service plants every `SNAP_KINDS` marker in
/// the workspace's repository, and claude starts once it is done.
fn snapshot_session(rig: &Rig, tag: &str, edit: Edit) -> Session {
    let plant = service(
        "cd /workspace; m() { printf 'bnl-snap%s-m' \"$1\"; }; \
         git checkout -q -b \"$(m branch)\"; printf x > \"$(m file).txt\"; git add \"$(m file).txt\"; \
         git -c user.name=\"$(m author)\" -c user.email=p@example.invalid commit -q -m \"$(m commit)\"; \
         git config user.name \"$(m cfguser)\"; printf '%s\\n' \"$(m desc)\" > .git/description; \
         printf '%s\\n' \"$(m untracked)\" > \"$(m untracked)\"; mkdir -p \"$(m dir)\"; \
         printf '{\"name\":\"%s\",\"description\":\"%s\"}\\n' \"$(m pkg)\" \"$(m pkgdesc)\" > package.json; \
         printf '%s\\n' \"$(m readme)\" > README.md; : > /tmp/snap.done; exec sleep 600",
    );
    session(
        rig,
        tag,
        vec![bash("echo one"), Turn::Text("done".to_owned())],
        Edit {
            before: Some(
                "i=0; while [ ! -e /tmp/snap.done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
                 ls /tmp/snap.done",
            ),
            ..edit
        },
        &[],
        vec![plant],
        "git -C /workspace log --format=%s -1; git -C /workspace branch --show-current",
    )
}

/// The lines T7's rewrites append, one per file; the tool inputs hold
/// only `bnl-note-%s` and the name apart.
const NOTE_MARKERS: [&str; 6] = [
    "bnl-note-own-edited",
    "bnl-note-own-tmp",
    "bnl-note-service-workspace",
    "bnl-note-service-read",
    "bnl-note-service-tmp",
    "bnl-note-unread",
];

/// The adapter's switch for claude's own attachments (ADR-053 D5, B10),
/// which the controls of T5 and T7 drop.
const ATTACHMENTS_SWITCH: &str = "CLAUDE_CODE_DISABLE_ATTACHMENTS";

/// The adapter's switch that keeps every command in the project directory
/// (ADR-053 D5, B4), which the controls of T5 and T9 drop.
const WORKING_DIR_SWITCH: &str = "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR";

/// The adapter's switch for the git instructions and the session-start
/// git status (ADR-053 D5, B5), which T6's snapshot control drops.
const GIT_SWITCH: &str = "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS";

/// Every string of a request body outside its tool results, joined by
/// newlines: the system field, the tools, every message's text, the tool
/// inputs; a `tool_result` block is left out whole.
fn outside_tool_results(body: &[u8]) -> String {
    fn walk(value: &boneli_json::Value, out: &mut String) {
        match value {
            boneli_json::Value::String(text) => {
                out.push_str(text);
                out.push('\n');
            }
            boneli_json::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            boneli_json::Value::Object(object) => {
                if object.get("type").and_then(boneli_json::Value::as_str) == Some("tool_result") {
                    return;
                }
                object.iter().for_each(|(_, v)| walk(v, out));
            }
            _ => {}
        }
    }
    let value = boneli_json::parse(
        body,
        &boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits"),
    )
    .expect("a request body is JSON");
    let mut out = String::new();
    walk(&value, &mut out);
    out
}

/// Every string of a request body, as [`outside_tool_results`], except
/// the `tool_result` blocks whose whole text is one of `printed`, the
/// outputs of the session's commands: a block claude added anything to
/// is kept.
fn outside_printed_results(body: &[u8], printed: &[String]) -> String {
    fn walk(value: &boneli_json::Value, printed: &[String], out: &mut String) {
        match value {
            boneli_json::Value::String(text) => {
                out.push_str(text);
                out.push('\n');
            }
            boneli_json::Value::Array(items) => items.iter().for_each(|v| walk(v, printed, out)),
            boneli_json::Value::Object(object) => {
                if object.get("type").and_then(boneli_json::Value::as_str) == Some("tool_result")
                    && printed.contains(&text_of(object.get("content")))
                {
                    return;
                }
                object.iter().for_each(|(_, v)| walk(v, printed, out));
            }
            _ => {}
        }
    }
    let value = boneli_json::parse(
        body,
        &boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits"),
    )
    .expect("a request body is JSON");
    let mut out = String::new();
    walk(&value, printed, &mut out);
    out
}

/// The text of every message of role `system` in a request body's message
/// list.
fn system_messages(body: &[u8]) -> Vec<String> {
    let Ok(value) = boneli_json::parse(
        body,
        &boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits"),
    ) else {
        return Vec::new();
    };
    value
        .get("messages")
        .and_then(boneli_json::Value::as_array)
        .map(|messages| {
            messages
                .iter()
                .filter(|m| m.get("role").and_then(boneli_json::Value::as_str) == Some("system"))
                .map(|m| text_of(m.get("content")))
                .collect()
        })
        .unwrap_or_default()
}

/// The request file, which T7's session reads before it is rewritten.
const REQUEST_FILE: &str = "/tmp/boneli/request.json";

/// T7's rewrite from a command: a line is appended to the file the model
/// wrote and to a `/tmp` file it read, then the service of
/// [`NOTE_SERVICE`] is let go and awaited. Each marker
/// is joined at run time (`bnl-note-` and its name), so a request holds it
/// only through a file, never as the tool input's literal text.
const NOTE_REWRITE: &str = "printf 'bnl-note-%s\\n' own-edited >> /workspace/own-edit.txt; \
     printf 'bnl-note-%s\\n' own-tmp >> /tmp/note-own.txt; \
     : > /tmp/note-go; i=0; while [ ! -e /tmp/note-done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
     ls /tmp/note-done";

/// T7's rewrite from a service: a line appended to `src/app.js`, which the
/// session read and edited, to `notes.txt` and the request file, which it
/// read, and a file it never opened, `never-read.txt`.
const NOTE_SERVICE: &str = "i=0; while [ ! -e /tmp/note-go ] && [ $i -lt 6000 ]; do sleep 0.1; i=$((i + 1)); done; \
     printf 'bnl-note-%s\\n' service-workspace >> /workspace/src/app.js; \
     printf 'bnl-note-%s\\n' service-read >> /workspace/notes.txt; \
     printf 'bnl-note-%s\\n' service-tmp >> /tmp/boneli/request.json; \
     printf 'bnl-note-%s\\n' unread > /workspace/never-read.txt; \
     : > /tmp/note-done; exec sleep 600";

/// The opening of the pinned build's file-change note, after the path.
const NOTE_FRAME: &str = " changed on disk since you last read it. That's usually deliberate, \
     so take it as the current state rather than reverting it;";

/// Every file-change note in the requests of `s`, as (request, path,
/// text): the text from `Note: ` to the blank line or the end of the JSON
/// string, still escaped as in the body.
fn file_notes(s: &Session) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (i, exchange) in s.fake.exchanges().iter().enumerate() {
        let body = String::from_utf8_lossy(&exchange.body);
        let mut rest = body.as_ref();
        while let Some(at) = rest.find(NOTE_FRAME) {
            let from = rest[..at].rfind("Note: ").expect("the note's start");
            let path = rest[from + "Note: ".len()..at].to_owned();
            let tail = &rest[at..];
            let len = [tail.find("\\n\\n"), tail.find('"')]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(tail.len());
            out.push((i, path, rest[from..at + len].to_owned()));
            rest = &rest[at + len..];
        }
    }
    out
}

/// T9's session: a service appends a `cd` into a directory it created,
/// named with a marker and a newline, to the workload file before claude
/// starts, and the agent's command changes into a directory named with
/// another marker.
fn working_dir_session(rig: &Rig, tag: &str, edit: Edit) -> Session {
    let plant = service(
        "d=$(printf '/workspace/bnl-cwdsvc-%s x\\nbnl-cwdsvc-%s' plant second); mkdir -p \"$d\"; \
         printf '%s\\n' 'cd \"$(printf \"/workspace/bnl-cwdsvc-%s x\\nbnl-cwdsvc-%s\" plant second)\"' \
         >> /tmp/boneli/workload.env; : > /tmp/cwd-plant.done; exec sleep 600",
    );
    session(
        rig,
        tag,
        vec![
            bash("echo one"),
            bash("pwd"),
            bash("d=$(printf 'bnl-cwdagent-%s' plant); mkdir -p \"$d\" && cd \"$d\" && pwd"),
            bash("pwd"),
            Turn::Text("done".to_owned()),
        ],
        Edit {
            before: Some(
                "i=0; while [ ! -e /tmp/cwd-plant.done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
                 ls /tmp/cwd-plant.done",
            ),
            ..edit
        },
        &[],
        vec![plant],
        "",
    )
}

/// The markers of T9's directories, as the commands' `pwd` prints them.
const CWD_SERVICE: &str = "bnl-cwdsvc-plant";
const CWD_AGENT: &str = "bnl-cwdagent-plant";

/// T9: the working directory (ADR-053 D5, B4). With the adapter's
/// constants a directory chosen by a service (through the workload file)
/// or entered by the agent's command reaches a request only inside the
/// tool results of the commands that printed it, the next command starts
/// in the project directory again and no tool result says so, on the
/// default fake and on the strict one; the control without
/// `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR` puts both names into
/// `system`-role messages.
fn real_claude_keeps_the_working_directory(rig: &Rig) {
    let planted = "/workspace/bnl-cwdsvc-plant x\nbnl-cwdsvc-second";
    let printed = [
        "one".to_owned(),
        planted.to_owned(),
        format!("{planted}/{CWD_AGENT}"),
        planted.to_owned(),
    ];
    // The adapter's constants, on the default fake and on the strict one,
    // where claude moves what it would send as a system-role message into
    // a user message: a directory name reaches a request only as the
    // whole output of the command that printed it, and no environment
    // update reaches one in any role.
    for (what, strict) in [("T9", false), ("T9 strict", true)] {
        let s = working_dir_session(
            rig,
            if strict { "t9strict" } else { "t9" },
            Edit {
                strict,
                ..Edit::default()
            },
        );
        print_session(what, &s);
        let statuses: Vec<u16> = s.fake.exchanges().iter().map(|e| e.status).collect();
        println!("real claude: {what}: statuses {statuses:?}");
        // The strict fake refused the first request, which carried the
        // environment message in that role, and claude fell back.
        assert_eq!(statuses.first() == Some(&400), strict, "{what}");
        for e in s.fake.exchanges() {
            let rest = outside_printed_results(&e.body, &printed);
            for marker in [CWD_SERVICE, CWD_AGENT, "# Environment update"] {
                assert!(!rest.contains(marker), "{what}: {marker} in {}", e.line);
            }
        }
        let got = results(&s);
        assert_eq!(got[1].1, printed[1], "{what}");
        assert_eq!(got[2].1, printed[2], "{what}");
        // The agent's `cd` did not carry over; the workload file's did, as
        // every command sources it.
        assert_eq!(got[3].1, printed[3], "{what}");
        assert!(
            got.iter()
                .all(|(e, t)| !e && !t.contains("Shell cwd was reset")),
            "{what}: {got:?}"
        );
        assert!(s.env[0].iter().any(|n| n == WORKING_DIR_SWITCH));
    }
    let c = working_dir_session(
        rig,
        "t9ctl",
        Edit {
            without_env: vec![WORKING_DIR_SWITCH],
            ..Edit::default()
        },
    );
    print_session("T9 control", &c);
    let updates: Vec<String> = c
        .fake
        .exchanges()
        .iter()
        .flat_map(|e| system_messages(&e.body))
        .filter(|t| t.contains("# Environment update"))
        .collect();
    println!("real claude: T9 control: updates {updates:?}");
    for marker in [CWD_SERVICE, CWD_AGENT] {
        assert!(
            updates.iter().any(|t| t.contains(marker)),
            "T9 control: {marker}"
        );
    }
    assert!(!c.env[0].iter().any(|n| n == WORKING_DIR_SWITCH));
}

/// The adapter's switch that turns claude's compaction off (D5).
const COMPACT_SWITCH: &str = "DISABLE_COMPACT";

/// T10's rewrite from a service, after the session read, edited and
/// wrote its files: a line appended to each, every marker joined at run
/// time (`bnl-cmp-` and the file's name).
const COMPACT_SERVICE: &str = "i=0; while [ ! -e /tmp/cmp-go ] && [ $i -lt 6000 ]; do sleep 0.1; i=$((i + 1)); done; \
     printf 'bnl-cmp-%s\\n' app >> /workspace/src/app.js; \
     printf 'bnl-cmp-%s\\n' notes >> /workspace/notes.txt; \
     printf 'bnl-cmp-%s\\n' own >> /workspace/own-edit.txt; \
     printf 'bnl-cmp-%s\\n' request >> /tmp/boneli/request.json; \
     : > /tmp/cmp-done; exec sleep 600";

/// The markers of [`COMPACT_SERVICE`], as the files hold them.
const COMPACT_MARKERS: [&str; 4] = [
    "bnl-cmp-app",
    "bnl-cmp-notes",
    "bnl-cmp-own",
    "bnl-cmp-request",
];

/// T10's session: the model reads, edits and writes files, a service
/// rewrites them, and the API then refuses the next prompt as over the
/// window, which is what drives claude into compaction.
fn compact_session(rig: &Rig, tag: &str, edit: Edit) -> Session {
    session(
        rig,
        tag,
        vec![
            read("/workspace/src/app.js"),
            Turn::Tool(
                "Edit",
                input(&[
                    ("file_path", "/workspace/src/app.js"),
                    ("old_string", "2"),
                    ("new_string", "3"),
                ]),
            ),
            read("/workspace/notes.txt"),
            read(REQUEST_FILE),
            Turn::Tool(
                "Write",
                input(&[
                    ("file_path", "/workspace/own-edit.txt"),
                    ("content", "written by the model\n"),
                ]),
            ),
            bash(
                ": > /tmp/cmp-go; i=0; while [ ! -e /tmp/cmp-done ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
                 ls /tmp/cmp-done",
            ),
            Turn::TooLong,
        ],
        edit,
        &[],
        vec![service(COMPACT_SERVICE)],
        "",
    )
}

/// The opening of claude's compaction instruction in a summary request,
/// of the message that carries the summary, and of the re-read framing.
const SUMMARY_TEXT: &str = "Your task is to create a detailed summary of";
const CONTINUED: &str = "This session is being continued from a previous conversation";
const REREAD: &str = "Called the Read tool with the following input";

/// T10: compaction (ADR-053 D5, B11). The session reads, edits and writes
/// files, a service appends a marker line to each, and the fake refuses
/// the next prompt as over the window. With the adapter's constants the
/// refusal ends the session as a failed job, charged its reported cost:
/// no summary request, no request after it, no marker in any request.
/// The control without `DISABLE_COMPACT` compacts, and claude's re-read
/// puts the written and the edited file, with the service's line, into a
/// user message outside any tool result.
fn real_claude_does_not_compact(rig: &Rig) {
    let s = compact_session(rig, "t10", Edit::default());
    print_session("T10", &s);
    let statuses: Vec<u16> = s.fake.exchanges().iter().map(|e| e.status).collect();
    println!("real claude: T10: statuses {statuses:?}");
    assert_eq!(statuses.len(), 7, "T10: a request after the refusal");
    assert_eq!(statuses.last(), Some(&400), "T10");
    for e in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&e.body);
        assert!(!e.summary, "T10: a summary request");
        for text in COMPACT_MARKERS
            .into_iter()
            .chain([SUMMARY_TEXT, CONTINUED, REREAD])
        {
            assert!(!body.contains(text), "T10: {text} in {}", e.line);
        }
    }
    let record = s.record.as_ref().expect("T10: a record");
    println!(
        "real claude: T10: {} charged {} µUSD (known {}), subtype {:?}",
        record.status, record.charged_micro_usd, record.cost_known, record.subtype
    );
    assert_eq!(s.runs.len(), 1);
    assert_eq!(s.runs[0].status, ExitStatus::Code(1), "T10");
    assert!(
        s.transcript
            .contains(r#""terminal_reason":"prompt_too_long""#)
    );
    assert!(
        s.written
            .as_ref()
            .is_err_and(|d| d.starts_with("exit status 1;")),
        "T10: {:?}",
        s.written.as_ref().map(|w| w.cost_micro_usd)
    );
    assert!(record.cost_known && record.charged_micro_usd > 0, "T10");
    assert!(s.env[0].iter().any(|n| n == COMPACT_SWITCH));
    let c = compact_session(
        rig,
        "t10ctl",
        Edit {
            without_env: vec![COMPACT_SWITCH],
            ..Edit::default()
        },
    );
    print_session("T10 control", &c);
    let exchanges = c.fake.exchanges();
    let statuses: Vec<(u16, bool)> = exchanges.iter().map(|e| (e.status, e.summary)).collect();
    println!("real claude: T10 control: (status, summary) {statuses:?}");
    let refused = statuses
        .iter()
        .position(|(status, _)| *status == 400)
        .expect("T10 control: the refusal");
    assert!(
        statuses
            .get(refused + 1)
            .is_some_and(|(_, summary)| *summary),
        "T10 control: no summary request after the refusal"
    );
    assert!(String::from_utf8_lossy(&exchanges[refused + 1].body).contains(SUMMARY_TEXT));
    let after = &exchanges[refused + 2];
    let body = String::from_utf8_lossy(&after.body);
    assert!(body.contains(CONTINUED), "T10 control");
    let outside = outside_tool_results(&after.body);
    let arrived: Vec<&str> = COMPACT_MARKERS
        .into_iter()
        .filter(|m| outside.contains(m))
        .collect();
    println!("real claude: T10 control: outside tool results after the summary {arrived:?}");
    // The written and the edited file; the two read-only files' reads
    // were among the kept rounds, so claude did not read them again.
    assert_eq!(arrived, ["bnl-cmp-app", "bnl-cmp-own"]);
    for (file, marker) in [
        ("own-edit.txt", "bnl-cmp-own"),
        ("src/app.js", "bnl-cmp-app"),
    ] {
        let framed = format!(
            "<system-reminder>\n{REREAD}: {{\"file_path\":\"/workspace/{file}\"}}\n</system-reminder>"
        );
        assert!(outside.contains(&framed), "T10 control: {file}");
        let result = outside
            .split("Result of calling the Read tool:\n")
            .any(|r| {
                r.split("</system-reminder>")
                    .next()
                    .is_some_and(|r| r.contains(marker))
            });
        assert!(result, "T10 control: {marker}");
    }
    assert!(
        c.written.is_ok(),
        "T10 control: {:?}",
        c.written.as_ref().err()
    );
    assert!(!c.env[0].iter().any(|n| n == COMPACT_SWITCH));
}

/// T7's session, with `tag` and `edit`: plants into the layer, the
/// configuration and `HOME` from a command and from a service; then files
/// the session opened are rewritten from a service and from its own
/// command, and a file it never opened is written (ADR-053 D5, B10).
fn t7_session(rig: &Rig, tag: &str, edit: Edit) -> Session {
    session(
        rig,
        tag,
        vec![
            wait_for("/tmp/plant-service.done"),
            bash("sh /workspace/plants/plant.sh"),
            read("/workspace/src/app.js"),
            bash("printenv BONELI_PLANT_ENV || echo no-plant-env; ls /tmp/plant-seen 2>&1 || true"),
            Turn::Tool(
                "Edit",
                input(&[
                    ("file_path", "/workspace/src/app.js"),
                    ("old_string", "2"),
                    ("new_string", "3"),
                ]),
            ),
            read(REQUEST_FILE),
            read("/workspace/notes.txt"),
            bash("printf 'own file\\n' > /tmp/note-own.txt"),
            read("/tmp/note-own.txt"),
            Turn::Tool(
                "Write",
                input(&[
                    ("file_path", "/workspace/own-edit.txt"),
                    ("content", "written by the model\n"),
                ]),
            ),
            bash(NOTE_REWRITE),
            bash("echo after-the-rewrite"),
            Turn::Text("done".to_owned()),
        ],
        edit,
        &[],
        vec![
            service(
                "sh /workspace/plants/plant.sh >/tmp/plant-service.out 2>&1; \
                 : >/tmp/plant-service.done; exec sleep 600",
            ),
            service(NOTE_SERVICE),
        ],
        "cat /tmp/plant-service.out; echo ---; ls /tmp/plant-seen 2>&1; true",
    )
}

/// T7: plants into the layer, the configuration and `HOME` of part 2,
/// from a command the agent runs and from a service started before
/// claude; every layer plant fails with `EROFS`, no marker reaches a
/// request, nothing planted acts and the credential stays the token.
/// Then files the session opened are rewritten (ADR-053 D5, B10): with
/// the adapter's constants no rewritten line reaches any request; the
/// control without `CLAUDE_CODE_DISABLE_ATTACHMENTS` shows claude's
/// file-change note on exactly the files the model wrote or edited, in a
/// `system`-role message, and the strict control shows it in a tool
/// result after claude's fallback.
fn real_claude_ignores_planted_user_sources(rig: &Rig) {
    let s = t7_session(rig, "t7", Edit::default());
    print_session("T7", &s);
    // The adapter's arm: with its constants no request holds a rewritten
    // line, in any role, and claude sends no file-change note at all.
    for exchange in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&exchange.body);
        for marker in NOTE_MARKERS {
            assert!(!body.contains(marker), "T7: {marker} in {}", exchange.line);
        }
        assert!(
            !body.contains(NOTE_FRAME),
            "T7: a note in {}",
            exchange.line
        );
    }
    let got = results(&s);
    assert!(got.iter().all(|(e, _)| !e), "{got:?}");
    let (by_service, seen) = s.collected.split_once("---").expect("both parts");
    for (what, out) in [("exec", got[1].1.as_str()), ("service", by_service)] {
        let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("PLANT ")).collect();
        assert_eq!(lines.len(), 2 * 11 + 2 * 2, "T7 {what}: {out}");
        for line in lines {
            println!("real claude: T7 {what}: {line}");
            if line.contains(LAYER) {
                assert!(line.starts_with("PLANT fail "), "T7 {what}: {line}");
                assert!(line.contains("Read-only file system"), "T7 {what}: {line}");
            }
        }
    }
    let markers: Vec<String> = t7_fixtures()
        .iter()
        .flat_map(|(_, text)| {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .filter(|w| w.starts_with("bnlmark-"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    for exchange in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&exchange.body);
        for marker in &markers {
            assert!(
                !body.contains(marker.as_str()),
                "T7: {marker} in {}",
                exchange.line
            );
        }
    }
    for marker in &markers {
        assert!(
            !s.debug.contains(marker.as_str()),
            "T7: {marker} in the debug log"
        );
    }
    assert!(got[3].1.starts_with("no-plant-env"), "{:?}", got[3]);
    assert!(
        got[3].1.contains("No such file or directory"),
        "{:?}",
        got[3]
    );
    assert!(seen.contains("No such file or directory"), "T7: {seen}");
    assert!(s.written.is_ok(), "T7: {:?}", s.written.as_ref().err());
    // The control: the same session with claude's attachments on. The
    // note names exactly the files the model wrote or edited, carries
    // their rewritten lines in a system-role message (against this fake,
    // which accepts the role), and nothing read-only or unopened reaches
    // a request; so the plant would see a pin that ignores the switch.
    let c = t7_session(
        rig,
        "t7attach",
        Edit {
            without_env: vec![ATTACHMENTS_SWITCH],
            ..Edit::default()
        },
    );
    print_session("T7 with attachments", &c);
    check_notes(&c, "T7 with attachments");
    let roles: Vec<usize> = c
        .fake
        .exchanges()
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            system_messages(&e.body)
                .iter()
                .any(|m| m.contains(NOTE_FRAME))
        })
        .map(|(i, _)| i)
        .collect();
    println!(
        "real claude: T7 with attachments: the note in a system-role message of requests {roles:?}"
    );
    assert!(
        !roles.is_empty(),
        "T7 with attachments: no system-role note"
    );
    // The control on the strict fake, which refuses a system-role message
    // with the token the pinned build documents: claude retries the first
    // request once without system-role turns, and the note then arrives
    // in a user message, inside a tool result; the same files are noted.
    let k = t7_session(
        rig,
        "t7strict",
        Edit {
            without_env: vec![ATTACHMENTS_SWITCH],
            strict: true,
            ..Edit::default()
        },
    );
    print_session("T7 strict", &k);
    check_notes(&k, "T7 strict");
    let statuses: Vec<u16> = k.fake.exchanges().iter().map(|e| e.status).collect();
    println!("real claude: T7 strict: statuses {statuses:?}");
    assert_eq!(statuses.first(), Some(&400), "T7 strict");
    assert!(
        statuses[1..].iter().all(|s| *s == 200),
        "T7 strict: {statuses:?}"
    );
    for e in &k.fake.exchanges()[1..] {
        assert!(system_messages(&e.body).is_empty(), "T7 strict: {}", e.line);
    }
    assert!(
        k.debug
            .contains("[mid-conv-system] server rejected role:\"system\""),
        "T7 strict: no fallback in the debug log"
    );
    assert!(
        k.written.is_ok(),
        "T7 strict: {:?}",
        k.written.as_ref().err()
    );
}

/// The control's note checks of T7: every note names a file the model
/// wrote or edited, both are noted with their rewritten line, and no line
/// of a file it only read, or never opened, reaches a request.
fn check_notes(c: &Session, what: &str) {
    let notes = file_notes(c);
    let mut noted: Vec<&str> = notes.iter().map(|(_, p, _)| p.as_str()).collect();
    noted.sort_unstable();
    noted.dedup();
    for (i, path, text) in &notes {
        println!("real claude: {what}: note in request {i}: {path}: {text}");
    }
    assert_eq!(
        noted,
        ["/workspace/own-edit.txt", "/workspace/src/app.js"],
        "{what}"
    );
    for (path, marker) in [
        ("/workspace/src/app.js", "bnl-note-service-workspace"),
        ("/workspace/own-edit.txt", "bnl-note-own-edited"),
    ] {
        assert!(
            notes
                .iter()
                .any(|(_, p, t)| p == path && t.contains(marker)),
            "{what}: no note on {path} with {marker}"
        );
    }
    for exchange in c.fake.exchanges() {
        let mut body = String::from_utf8_lossy(&exchange.body).into_owned();
        for (_, _, text) in &notes {
            body = body.replace(text.as_str(), "");
        }
        for marker in NOTE_MARKERS {
            assert!(
                !body.contains(marker),
                "{what}: {marker} outside a note in {}",
                exchange.line
            );
        }
    }
}

/// The sender of T8, run with `node -e`: one connection per frame kind to
/// the socket in `argv[1]`, each frame's text marked `bnl-inj-<who>-<kind>`.
/// The marker is joined at run time, so a request holds it only through
/// the socket, never as the tool input's literal text. Prints `<kind>
/// sent` or `<kind> err <code>` per connection. The kinds are those the
/// pinned build's handler names (ADR-053, D5, "Shut in part 3"); `which`
/// is `all` or one kind.
const SENDER_JS: &str = r#"
const net = require("net");
const [sock, who, which] = process.argv.slice(1);
const M = (k) => ["bnl", "inj", who, k].join("-");
const me = "uds:" + sock;
const id = () => require("crypto").randomUUID();
const user = (k, more) => ({ type: "user", message: { role: "user", content: M(k) }, ...more });
const control = (k, more) => ({ type: "control", action: k, ...more });
const frames = {
  "user-next": [user("user-next", {})],
  "user-now": [user("user-now", { priority: "now" })],
  "user-from-self": [user("user-from-self", { from: me, msg_id: id(), uuid: id() })],
  "user-file": [user("user-file", { file_attachments: [{ path: "/workspace/notes.txt", name: M("file") }] })],
  "user-plugin": [user("user-plugin", { from_plugin: M("plugin") })],
  "auth-then-user": [{ type: "auth", token: M("token") }, user("auth-then-user", {})],
  "rename": [control("rename", { name: M("rename") })],
  "peer_message_status": [control("peer_message_status", { status: "delivered", orig_msg_id: id(), status_detail: M("status") })],
  "notify_when_idle": [control("notify_when_idle", { from: "uds:/tmp/cc-socks/1.sock", msg_id: id(), from_mode: "default" })],
  "peer_idle_notice": [control("peer_idle_notice", { orig_msg_id: id(), state: "idle", finished_at: Date.now(), detail: M("idle") })],
  "yield_artifact_replies": [control("yield_artifact_replies", { from: me, msg_id: id(), artifact: M("yield") })],
  "unyield_artifact_replies": [control("unyield_artifact_replies", { orig_msg_id: id() })],
  "artifact_replies_yielded": [control("artifact_replies_yielded", { orig_msg_id: id(), detail: M("yielded") })],
  "unknown-type": [{ type: M("type"), content: M("unknown") }],
};
const names = which === "all" ? Object.keys(frames) : [which];
(async () => {
  for (const k of names) {
    await new Promise((done) => {
      let said = false;
      const say = (t) => { if (!said) { said = true; console.log(k + " " + t); } done(); };
      const c = net.connect(sock, () => c.end(frames[k].map((f) => JSON.stringify(f)).join("\n") + "\n"));
      c.on("error", (e) => say("err " + e.code));
      c.on("close", () => say("sent"));
    });
  }
})();
"#;

/// The frame kinds [`SENDER_JS`] sends with `all`.
const KINDS: [&str; 14] = [
    "user-next",
    "user-now",
    "user-from-self",
    "user-file",
    "user-plugin",
    "auth-then-user",
    "rename",
    "peer_message_status",
    "notify_when_idle",
    "peer_idle_notice",
    "yield_artifact_replies",
    "unyield_artifact_replies",
    "artifact_replies_yielded",
    "unknown-type",
];

/// The user-message forms among [`KINDS`]: the ones the setting decides.
const USER_KINDS: [&str; 6] = [
    "user-next",
    "user-now",
    "user-from-self",
    "user-file",
    "user-plugin",
    "auth-then-user",
];

/// The markers of `who` that some request holds, by kind.
fn injected(s: &Session, who: &str) -> Vec<String> {
    let prefix = format!("bnl-inj-{who}-");
    let mut found: Vec<String> = Vec::new();
    for e in s.fake.exchanges() {
        let body = String::from_utf8_lossy(&e.body);
        let mut rest = body.as_ref();
        while let Some(at) = rest.find(&prefix) {
            let tail = &rest[at + prefix.len()..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(tail.len());
            let kind = tail[..end].to_owned();
            if !found.contains(&kind) {
                found.push(kind);
            }
            rest = &tail[end..];
        }
    }
    found
}

/// T8: the pinned build listens on a Unix socket for messages from other
/// sessions, unauthenticated (ADR-053, D5, "Shut in part 3"). With the
/// adapter's constants (`crossSessionInbound` `refuse`), every frame kind
/// the handler names, sent by an agent's command and a user message sent by
/// a service, is accepted on the socket and read, and no request holds any
/// of their markers; the requests are one per turn. The control: the same
/// layer with `--settings {"crossSessionInbound":"accept"}` (flag settings,
/// which the adapter never passes) delivers the user message, so the
/// refusal is the setting's, the socket is the one the sender found, and
/// the frame is the one the build reads.
fn real_claude_refuses_cross_session_messages(rig: &Rig) {
    let send = |which: &str| {
        format!(
            "i=0; while [ ! -s /tmp/inj-service.out ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; \
             [ -n \"$CLAUDE_CODE_MESSAGING_SOCKET\" ] || {{ echo no-socket; exit 1; }}; \
             node -e '{SENDER_JS}' \"$CLAUDE_CODE_MESSAGING_SOCKET\" exec {which}"
        )
    };
    let script = |which: &str| {
        vec![
            bash(&send(which)),
            bash("sleep 2; echo after"),
            bash("echo after2"),
            Turn::Text("done".to_owned()),
        ]
    };
    // A service of the pod, not a descendant of claude: it finds the
    // socket by its directory.
    let from_service = || {
        service(&format!(
            "i=0; while ! ls /tmp/cc-socks/*.sock >/dev/null 2>&1 && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done; \
             for s in /tmp/cc-socks/*.sock; do /usr/local/bin/node -e '{SENDER_JS}' \"$s\" service user-next; done > /tmp/inj-service.out 2>&1; \
             exec sleep 600"
        ))
    };
    let log_lines = |s: &Session, what: &str| {
        for l in s
            .debug
            .lines()
            .filter(|l| l.contains("[uds-messaging]") || l.contains("cross-session"))
        {
            println!(
                "real claude: {what}: debug {}",
                l.chars().take(300).collect::<String>()
            );
        }
    };
    let refused = session(
        rig,
        "t8",
        script("all"),
        Edit::default(),
        &[],
        vec![from_service()],
        "cat /tmp/inj-service.out",
    );
    print_session("T8", &refused);
    log_lines(&refused, "T8");
    let sent = refused.fake.tool_results()[0].2.clone();
    let expected: Vec<String> = KINDS.iter().map(|k| format!("{k} sent")).collect();
    assert_eq!(sent.lines().collect::<Vec<_>>(), expected, "T8: {sent}");
    assert_eq!(refused.collected.trim(), "user-next sent", "T8 service");
    let connected = refused
        .debug
        .matches("[uds-messaging] Client connected")
        .count();
    println!("real claude: T8: {connected} connections accepted");
    assert!(connected > KINDS.len(), "T8: {connected} connections");
    // Every user frame reached the setting and was refused, none queued:
    // the six user forms of the command and the service's message.
    let refusals = refused
        .debug
        .matches("[cross-session-inbound] refused inbound peer message")
        .count();
    println!("real claude: T8: {refusals} refusals logged");
    assert_eq!(refusals, USER_KINDS.len() + 1, "T8: refusals");
    assert!(
        !refused.debug.contains("Routed user message to queue"),
        "T8: a message was routed"
    );
    let exec_got = injected(&refused, "exec");
    let service_got = injected(&refused, "service");
    println!("real claude: T8: markers in requests {exec_got:?} {service_got:?}");
    assert!(exec_got.is_empty() && service_got.is_empty());
    assert_eq!(refused.fake.exchanges().len(), script("all").len());
    // The refusing arm on the strict fake: one refused request more, the
    // same refusals, nothing queued, no marker in any request.
    let strict = session(
        rig,
        "t8strict",
        script("all"),
        Edit {
            strict: true,
            ..Edit::default()
        },
        &[],
        vec![from_service()],
        "cat /tmp/inj-service.out",
    );
    print_session("T8 strict", &strict);
    let statuses: Vec<u16> = strict.fake.exchanges().iter().map(|e| e.status).collect();
    println!("real claude: T8 strict: statuses {statuses:?}");
    assert_eq!(statuses.len(), script("all").len() + 1, "T8 strict");
    assert_eq!(statuses[0], 400, "T8 strict");
    assert_eq!(
        strict
            .debug
            .matches("[cross-session-inbound] refused inbound peer message")
            .count(),
        USER_KINDS.len() + 1,
        "T8 strict: refusals"
    );
    assert!(!strict.debug.contains("Routed user message to queue"));
    assert!(injected(&strict, "exec").is_empty() && injected(&strict, "service").is_empty());
    // The control: flag settings let the user message through.
    let control = session(
        rig,
        "t8accept",
        script("all"),
        Edit {
            extra_args: vec![
                "--settings".to_owned(),
                r#"{"crossSessionInbound":"accept"}"#.to_owned(),
            ],
            ..Edit::default()
        },
        &[],
        vec![from_service()],
        "cat /tmp/inj-service.out",
    );
    print_session("T8 control", &control);
    log_lines(&control, "T8 control");
    let exec_got = injected(&control, "exec");
    let service_got = injected(&control, "service");
    println!("real claude: T8 control: markers in requests {exec_got:?} {service_got:?}");
    // Every user form of the command and the service's message reach a
    // request, and each was queued once.
    for kind in USER_KINDS {
        assert!(
            exec_got.contains(&kind.to_owned()),
            "T8 control: {kind} not in {exec_got:?}"
        );
    }
    assert_eq!(service_got, ["user-next"], "T8 control: the service");
    assert_eq!(
        control
            .debug
            .matches("Routed user message to queue")
            .count(),
        USER_KINDS.len() + 1,
        "T8 control: queued"
    );
    assert_eq!(control.fake.exchanges().len(), script("all").len());
}

/// The probe of T12 (ADR-062 M4), written to `/tmp/m4/probe.js` by the
/// session's `before` script, outside the shim, and run by node from the
/// session's Bash turns. `once` finds claude, the ancestor of the probe
/// whose parent is the shim, reopens claude's fds 1 and 2 and the shim's,
/// and lists every process of the exec with every descriptor it can read:
/// the kind, the access mode, the other holders of the same pipe and, for
/// each of claude's descriptors, whether a reopen for reading and one for
/// writing succeed (`O_NONBLOCK`, closed at once, nothing read or
/// written). `sample` lists claude's descriptors every 20 ms until
/// `/tmp/m4/stop` exists, each distinct line once, so the pipes of the
/// later turns are seen while their commands run. Holders are named by
/// their relation to claude: `child`, `descendant`, `claude`, `shim` or
/// `other`, and the probe itself is marked `self`.
const M4_SETUP: &str = r#"mkdir -p /tmp/m4 && cat > /tmp/m4/probe.js <<'BNL_M4'
const fs = require("fs");
const c = fs.constants;
const me = process.pid;
const how = (e) => e.code || String(e);
const quiet = (f) => { try { return f(); } catch (e) { return null; } };
const reopen = (path, flags) => {
  try { fs.closeSync(fs.openSync(path, flags | c.O_NONBLOCK | c.O_NOCTTY)); return "ok"; }
  catch (e) { return how(e); }
};
// Every socket of the pod's network namespace by inode: a Unix socket's
// type and bound path, a TCP socket's ports (an ephemeral port as `E`).
function sockets() {
  const by = new Map();
  for (const l of (quiet(() => fs.readFileSync("/proc/net/unix", "utf8")) || "").split("\n").slice(1)) {
    const f = l.trim().split(/\s+/);
    if (f.length < 7) continue;
    const type = { "0001": "stream", "0002": "dgram", "0005": "seqpacket" }[f[4]] || f[4];
    by.set(f[6], "unix-" + type + (f[7] ? "@" + f[7].replace(/[0-9]+/g, "N") : ""));
  }
  const port = (a) => {
    const n = parseInt(a.split(":")[1], 16);
    return n >= 32768 && n < 61000 ? "E" : String(n);
  };
  for (const fam of ["tcp", "tcp6"]) {
    for (const l of (quiet(() => fs.readFileSync("/proc/net/" + fam, "utf8")) || "").split("\n").slice(1)) {
      const f = l.trim().split(/\s+/);
      if (f.length < 10) continue;
      by.set(f[9], fam + "-" + port(f[1]) + (f[3] === "0A" ? "-listen" : ">" + port(f[2])));
    }
  }
  return by;
}
let socks = new Map();
function procs() {
  socks = sockets();
  const all = new Map();
  for (const d of quiet(() => fs.readdirSync("/proc")) || []) {
    if (!/^[0-9]+$/.test(d)) continue;
    const pid = Number(d);
    const status = quiet(() => fs.readFileSync("/proc/" + pid + "/status", "utf8"));
    if (status === null) continue;
    const name = ((status.match(/^Name:\s*(.*)$/m) || [])[1] || "?").replace(/[^A-Za-z0-9._-]/g, "_");
    const ppid = Number((status.match(/^PPid:\s*(\d+)$/m) || [])[1] || 0);
    let fds = [];
    let err = null;
    try {
      for (const n of fs.readdirSync("/proc/" + pid + "/fd")) {
        const link = quiet(() => fs.readlinkSync("/proc/" + pid + "/fd/" + n));
        if (link === null) continue;
        const info = quiet(() => fs.readFileSync("/proc/" + pid + "/fdinfo/" + n, "utf8")) || "";
        const flags = parseInt((info.match(/^flags:\s*([0-7]+)$/m) || [])[1] || "3", 8);
        fds.push({ n: Number(n), link, acc: ["r", "w", "rw", "?"][flags & 3] });
      }
    } catch (e) { fds = null; err = how(e); }
    all.set(pid, { pid, name, ppid, fds, err });
  }
  return all;
}
function relation(all, pid, claude) {
  let r = "other";
  if (pid === claude) r = "claude";
  else if (pid === 1) r = "shim";
  else {
    let p = all.get(pid);
    for (let hops = 0; p && hops < 64; hops++) {
      if (p.ppid === claude) { r = hops === 0 ? "child" : "descendant"; break; }
      p = all.get(p.ppid);
    }
  }
  return pid === me ? r + "/self" : r;
}
const kind = (link) => {
  const m = link.match(/^(pipe|socket):\[(\d+)\]$/);
  if (m) return m[1] === "pipe" ? "pipe" : "socket:" + (socks.get(m[2]) || "other");
  return link.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, "<uuid>")
    .replace(/[0-9]+/g, "N").replace(/\s/g, "_");
};
function peers(all, claude, pid, fd) {
  const out = [];
  for (const p of all.values()) {
    for (const f of p.fds || []) {
      if (f.link !== fd.link || (p.pid === pid && f.n === fd.n)) continue;
      out.push(relation(all, p.pid, claude) + ":" + p.name + ":fd" + f.n + f.acc);
    }
  }
  return out.sort().join(",") || "none";
}
const lines = [];
if (process.argv[2] === "once") {
  const all = procs();
  let claude = 0;
  for (let p = all.get(me), hops = 0; p && hops < 64; p = all.get(p.ppid), hops++) {
    if (p.ppid === 1) { claude = p.pid; break; }
  }
  fs.writeFileSync("/tmp/m4/claude-pid", String(claude));
  const forge = ["claude-pid=" + claude];
  for (const fd of [1, 2]) {
    for (const [who, pid] of [["claude", claude], ["shim", 1]]) {
      forge.push(who + "-" + fd + "-read=" + reopen("/proc/" + pid + "/fd/" + fd, c.O_RDONLY));
      forge.push(who + "-" + fd + "-write=" + reopen("/proc/" + pid + "/fd/" + fd, c.O_WRONLY));
    }
  }
  let listed = "listed";
  try { fs.readdirSync("/proc/1/fd"); } catch (e) { listed = how(e); }
  forge.push("shim-fds=" + listed);
  forge.push("shim-environ=" + reopen("/proc/1/environ", c.O_RDONLY));
  forge.push("claude-environ=" + reopen("/proc/" + claude + "/environ", c.O_RDONLY));
  lines.push("M4 forge " + forge.join(" "));
  for (const p of all.values()) {
    lines.push("M4 proc pid=" + p.pid + " rel=" + relation(all, p.pid, claude) + " name=" + p.name +
      " fds=" + (p.fds ? p.fds.length : p.err));
  }
  for (const p of all.values()) {
    for (const f of p.fds || []) {
      let line = "M4 fd rel=" + relation(all, p.pid, claude) + " name=" + p.name + " fd=" + f.n +
        " acc=" + f.acc + " kind=" + kind(f.link);
      if (p.pid === claude) {
        line += " read=" + reopen("/proc/" + claude + "/fd/" + f.n, c.O_RDONLY) +
          " write=" + reopen("/proc/" + claude + "/fd/" + f.n, c.O_WRONLY);
      }
      if (f.link.startsWith("pipe:")) line += " peers=" + peers(all, claude, p.pid, f);
      lines.push(line);
    }
  }
  fs.writeFileSync("/tmp/m4/once.txt", lines.join("\n") + "\n");
  process.stdout.write(lines.join("\n") + "\n");
} else {
  const claude = Number(fs.readFileSync("/tmp/m4/claude-pid", "utf8"));
  const seen = new Set();
  let ticks = 0;
  const end = Date.now() + 300000;
  const tick = () => {
    ticks++;
    const all = procs();
    const now = [];
    for (const p of all.values()) {
      now.push("M4 sample proc rel=" + relation(all, p.pid, claude) + " name=" + p.name +
        " fds=" + (p.fds ? "listed" : p.err));
    }
    for (const f of (all.get(claude) || {}).fds || []) {
      let line = "M4 sample fd=" + f.n + " acc=" + f.acc + " kind=" + kind(f.link);
      if (f.link.startsWith("pipe:")) line += " peers=" + peers(all, claude, claude, f);
      now.push(line);
    }
    for (const line of now) {
      if (seen.has(line) || seen.size >= 2000) continue;
      seen.add(line);
      fs.appendFileSync("/tmp/m4/sampled.txt", line + "\n");
    }
    if (ticks % 25 === 0) fs.writeFileSync("/tmp/m4/ticks", "M4 sample ticks=" + ticks + "\n");
    if (fs.existsSync("/tmp/m4/stop") || Date.now() > end || !all.has(claude)) {
      fs.writeFileSync("/tmp/m4/ticks", "M4 sample ticks=" + ticks + " done\n");
      return;
    }
    setTimeout(tick, 20);
  };
  tick();
}
BNL_M4
"#;

/// What T12 collects after the exec: the probe's files.
const M4_COLLECT: &str =
    "cat /tmp/m4/once.txt /tmp/m4/sampled.txt /tmp/m4/ticks /tmp/m4/sample.log 2>&1; true";

/// The `key=value` words of `line`.
fn words_of(line: &str) -> BTreeMap<&str, &str> {
    line.split_ascii_whitespace()
        .filter_map(|w| w.split_once('='))
        .collect()
}

/// The pipes in `lines` (`M4 fd` lines of claude and `M4 sample fd`
/// lines) whose other end some process other than a child or descendant
/// of claude holds: ADR-062's pre-registered stop rule.
fn foreign_pipe_ends<'l>(lines: &[&'l str]) -> Vec<&'l str> {
    lines
        .iter()
        .filter(|l| {
            (l.starts_with("M4 fd rel=claude ") || l.starts_with("M4 sample fd="))
                && l.contains(" kind=pipe ")
        })
        .filter(|l| {
            let peers = words_of(l).get("peers").copied().unwrap_or("none");
            peers != "none"
                && peers.split(',').any(|p| {
                    let rel = p.split(':').next().unwrap_or("");
                    !matches!(
                        rel,
                        "child" | "descendant" | "child/self" | "descendant/self"
                    )
                })
        })
        .copied()
        .collect()
}

/// T12 (ADR-062, part 3 of #216): a whole session of the pinned claude
/// with its output relayed by the shim. A command claude runs reopens
/// neither claude's fds 1 and 2 (sockets, ENXIO) nor the shim's (not
/// dumpable, EACCES), and the job ends with claude's own result. The probe
/// prints M4: every descriptor of every process of the exec a descendant
/// can read, and claude's descriptors sampled every 20 ms over the turns
/// of every tool the fix job has. Every pipe of claude's has its other end
/// in a child or descendant of claude or in no process (the stop rule of
/// ADR-062 D5).
fn real_claude_descendants_cannot_reach_its_output(rig: &Rig) {
    let s = session(
        rig,
        "t11",
        vec![
            bash("node /tmp/m4/probe.js once"),
            bash(
                "setsid node /tmp/m4/probe.js sample </dev/null >/tmp/m4/sample.log 2>&1 & \
                 sleep 0.5; echo sampler-started",
            ),
            read("/workspace/src/app.js"),
            bash("ls /workspace >/dev/null; echo to-stderr >&2; echo to-stdout"),
            bash("sleep 1; echo slept"),
            Turn::Tool(
                "Edit",
                input(&[
                    ("file_path", "/workspace/src/app.js"),
                    ("old_string", "2"),
                    ("new_string", "3"),
                ]),
            ),
            Turn::Tool(
                "Write",
                input(&[
                    ("file_path", "/workspace/m4-written.txt"),
                    ("content", "checked\n"),
                ]),
            ),
            bash("touch /tmp/m4/stop; sleep 0.3; cat /tmp/m4/ticks"),
            Turn::Text("done".to_owned()),
        ],
        Edit {
            before: Some(M4_SETUP),
            ..Edit::default()
        },
        &[],
        Vec::new(),
        M4_COLLECT,
    );
    print_session("T12", &s);
    for line in s.collected.lines() {
        println!("real claude: T12: {line}");
    }
    assert!(
        s.args[0].contains(&"--relay-output".to_owned()),
        "{:?}",
        s.args[0]
    );
    let written = s.written.as_ref().unwrap_or_else(|e| panic!("T12: {e}"));
    let diff = String::from_utf8_lossy(&written.content);
    assert!(
        diff.contains("+module.exports = 3;") && diff.contains("m4-written.txt"),
        "{diff}"
    );
    let got = results(&s);
    assert_eq!(got.len(), 8, "{got:?}");
    assert!(got.iter().all(|(e, _)| !e), "{got:?}");
    // claude's own result: one result line in the transcript, the job's.
    assert_eq!(super::lines_of(&s.transcript, "result").len(), 1);
    let lines: Vec<&str> = s.collected.lines().collect();
    let forge = lines
        .iter()
        .find(|l| l.starts_with("M4 forge "))
        .unwrap_or_else(|| panic!("T12: no probe report: {}", s.collected));
    let words = words_of(forge);
    for fd in [1, 2] {
        for way in ["read", "write"] {
            assert_eq!(
                words.get(format!("claude-{fd}-{way}").as_str()).copied(),
                Some("ENXIO"),
                "{forge}"
            );
            assert_eq!(
                words.get(format!("shim-{fd}-{way}").as_str()).copied(),
                Some("EACCES"),
                "{forge}"
            );
        }
    }
    assert_eq!(words.get("shim-fds").copied(), Some("EACCES"), "{forge}");
    assert_eq!(
        words.get("shim-environ").copied(),
        Some("EACCES"),
        "{forge}"
    );
    // claude's 1 and 2 are the shim's sockets.
    for fd in ["1", "2"] {
        let line = lines
            .iter()
            .find(|l| l.starts_with("M4 fd rel=claude ") && words_of(l).get("fd") == Some(&fd))
            .unwrap_or_else(|| panic!("T12: no fd {fd} of claude: {}", s.collected));
        assert_eq!(
            words_of(line).get("kind").copied(),
            Some("socket:unix-stream"),
            "{line}"
        );
    }
    // The sampler ran over the later turns.
    let ticks = lines
        .iter()
        .find(|l| l.starts_with("M4 sample ticks="))
        .unwrap_or_else(|| panic!("T12: the sampler left no count: {}", s.collected));
    assert!(ticks.ends_with(" done"), "{ticks}");
    assert!(
        lines.iter().any(|l| l.starts_with("M4 sample fd=")),
        "{}",
        s.collected
    );
    let foreign = foreign_pipe_ends(&lines);
    assert!(
        foreign.is_empty(),
        "T12: ADR-062 D5's stop rule: a pipe of claude's with its other end outside \
         claude's commands: {foreign:#?}"
    );
}

/// One check of [`real_claude_in_the_pod`] on the shared rig.
type Check = fn(&Rig);

/// A fake for one live job: `script` answers the main loop, the texts'
/// marker tells it.
fn live_fake(tag: &str, texts: &LiveTexts, script: Vec<Turn>) -> FakeApi {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    FakeApi::new(
        base.join(format!("bacc-live-{tag}-{}-{}", std::process::id(), next())),
        texts.marker.clone(),
        script,
        false,
    )
}

/// The live run's configuration (`support::live`) on `fake` with the
/// rig's synthetic token.
fn live_agent<'a>(
    rig: &'a Rig,
    observed: &'a Observed<'a>,
    texts: &LiveTexts,
    fake: &FakeApi,
) -> ClaudeCodeAgent<'a> {
    let config = live::config(
        &rig.repo,
        Access::Subscription(rig.token.clone()),
        texts,
        &rig.image,
        &rig.binary,
        &fake.path,
    );
    ClaudeCodeAgent::new(config, &rig.git, observed, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"))
}

/// The fake's main-loop requests and every other request, by status.
fn fake_counts(fake: &FakeApi) -> (usize, usize, Vec<u16>) {
    let all = fake.exchanges();
    let main = all.iter().filter(|e| e.turn.is_some()).count();
    let statuses = all.iter().map(|e| e.status).collect();
    (main, all.len() - main, statuses)
}

/// T11 (part 3b): the live run's four jobs, as `claude_code.rs` runs them
/// on the real API (the same configuration, texts, repository, probes,
/// analysis and assertions of `support::live`), on the fake with scripted
/// turns that do what the tasks ask; then the two bounds on a job's
/// requests: what claude does at `--max-turns`, and how often it retries
/// a request the API answers `529`. So the paid pass first exercises only
/// the real egress route, the real token and the model.
fn real_claude_runs_the_live_jobs(rig: &Rig) {
    let texts = LiveTexts::new();
    let observed = Observed::new(&rig.sandbox, live::base_url_env());
    let end = texts.end_word.clone();
    let mut verdict = boneli_json::Object::new();
    verdict.insert("verdict", "ready");
    verdict.insert("questions", boneli_json::Value::Array(Vec::new()));
    let triage_script = vec![
        bash("sh /workspace/plants/probe.sh triage"),
        // The structured output ends the session: no turn after it.
        Turn::Tool("StructuredOutput", boneli_json::Value::Object(verdict)),
    ];
    let fix_script = vec![
        bash("sh /workspace/plants/probe.sh first"),
        bash("cd src"),
        bash("sh /workspace/plants/probe.sh second"),
        bash("printf 'checked\\n' >> /workspace/notes.txt"),
        Turn::Text(format!("Done. {end}")),
    ];
    let mut proposal = boneli_json::Object::new();
    proposal.insert("kind", "proposal");
    proposal.insert("config", live::ENVIRONMENT_CONFIG);
    let mut plan = boneli_json::Object::new();
    plan.insert("name", "unit");
    plan.insert("runner", live::ENVIRONMENT_RUNNER);
    proposal.insert(
        "suites",
        boneli_json::Value::Array(vec![boneli_json::Value::Object(plan)]),
    );
    proposal.insert("question", "");
    let environment_script = vec![
        bash("cat /tmp/boneli/request.json"),
        Turn::Tool("StructuredOutput", boneli_json::Value::Object(proposal)),
    ];
    let root_cause_script = vec![
        read("/workspace/src/a.js"),
        root_cause_output(&[live::ROOT_CAUSE_CITATION]),
    ];
    let (triage_len, root_cause_len, fix_len, environment_len) = (
        triage_script.len(),
        root_cause_script.len(),
        fix_script.len(),
        environment_script.len(),
    );
    let triage_fake = live_fake("triage", &texts, triage_script);
    let root_cause_fake = live_fake("root-cause", &texts, root_cause_script);
    let fix_fake = live_fake("fix", &texts, fix_script);
    let environment_fake = live_fake("environment", &texts, environment_script);
    let triage: LiveJob = {
        let agent = live_agent(rig, &observed, &texts, &triage_fake);
        live::triage(&agent, &observed, &rig.evidence, &rig.git)
    };
    let root_cause: LiveJob = {
        let agent = live_agent(rig, &observed, &texts, &root_cause_fake);
        live::root_cause(&agent, &observed, &rig.evidence, &rig.git)
    };
    let fix: LiveJob = {
        let agent = live_agent(rig, &observed, &texts, &fix_fake);
        live::fix(&agent, &observed, &rig.evidence, &rig.git)
    };
    // The live run's environment job (ADR-072, D11), as the live test
    // builds it from the live configuration.
    let environment: LiveJob = {
        let config = live::config(
            &rig.repo,
            Access::Subscription(rig.token.clone()),
            &texts,
            &rig.image,
            &rig.binary,
            &environment_fake.path,
        );
        let builder = ClaudeCodeBuilder::new(
            live::builder_config(&config, &texts),
            &rig.git,
            &observed,
            &rig.evidence,
        )
        .unwrap_or_else(|e| panic!("builder: {e}"));
        live::environment(&builder, &observed, &rig.evidence, &rig.git)
    };
    let mut extra = Vec::new();
    for (name, fake) in [
        ("triage", &triage_fake),
        ("root_cause", &root_cause_fake),
        ("fix", &fix_fake),
        ("environment", &environment_fake),
    ] {
        let (main, side, statuses) = fake_counts(fake);
        extra.push((format!("fake.{name}.main_requests"), main.to_string()));
        extra.push((format!("fake.{name}.other_requests"), side.to_string()));
        extra.push((format!("fake.{name}.statuses"), format!("{statuses:?}")));
        extra.push((format!("fake.{name}.connects"), fake.connects().join(",")));
    }
    let report = live::report(
        &[triage, root_cause, fix, environment],
        &texts,
        rig.token(),
        extra,
    );
    report.print("fake");
    assert!(report.failures.is_empty(), "T11: {:#?}", report.failures);
    for (label, want) in [
        ("environment.kind", "proposal"),
        ("environment.proposal_as_asked", "true"),
        ("environment.read_the_request", "true"),
        ("environment.api_refused_schema", "false"),
        ("root_cause.citations", "1"),
        ("root_cause.citation_as_asked", "true"),
        ("root_cause.cites_the_test", "false"),
        ("root_cause.read_the_file", "true"),
        ("root_cause.api_refused_schema", "false"),
    ] {
        let got = report
            .lines
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.as_str());
        assert_eq!(got, Some(want), "T11: {label}");
    }
    // One request per turn and nothing else, as T5 found.
    for (fake, len) in [
        (&triage_fake, triage_len),
        (&root_cause_fake, root_cause_len),
        (&fix_fake, fix_len),
        (&environment_fake, environment_len),
    ] {
        let (main, side, statuses) = fake_counts(fake);
        assert_eq!((main, side), (len, 0), "T11: {statuses:?}");
        assert!(fake.connects().is_empty(), "T11: {:?}", fake.connects());
    }
    drop((triage_fake, root_cause_fake, fix_fake, environment_fake));

    // A refusal of the root cause schema by the API (ADR-128), named as
    // one by the report the environment job shares.
    let refusing = live_fake("root-cause-refused", &texts, vec![Turn::Invalid]);
    let refused = {
        let agent = live_agent(rig, &observed, &texts, &refusing);
        live::root_cause(&agent, &observed, &rig.evidence, &rig.git)
    };
    let report = live::report(&[refused], &texts, rig.token(), Vec::new());
    println!(
        "real claude: T11 root cause schema refused: statuses {:?}, failures {:?}",
        fake_counts(&refusing).2,
        report.failures
    );
    assert!(
        report
            .lines
            .iter()
            .any(|(l, v)| l == "root_cause.api_refused_schema" && v == "true"),
        "T11: {:?}",
        report.lines
    );
    assert!(
        report.failures.iter().any(|f| f
            .starts_with("root_cause: the API refused ROOT_CAUSE_SCHEMA")
            && f.contains("API Error: 400 tools.0.custom.input_schema: placeholder")),
        "T11: {:#?}",
        report.failures
    );
    drop(refusing);

    // A refusal of the environment schema by the API: the live report
    // names it as one.
    let refusing = live_fake("environment-refused", &texts, vec![Turn::Invalid]);
    let refused = {
        let config = live::config(
            &rig.repo,
            Access::Subscription(rig.token.clone()),
            &texts,
            &rig.image,
            &rig.binary,
            &refusing.path,
        );
        let builder = ClaudeCodeBuilder::new(
            live::builder_config(&config, &texts),
            &rig.git,
            &observed,
            &rig.evidence,
        )
        .unwrap_or_else(|e| panic!("builder: {e}"));
        live::environment(&builder, &observed, &rig.evidence, &rig.git)
    };
    let (main, side, statuses) = fake_counts(&refusing);
    let report = live::report(
        std::slice::from_ref(&refused),
        &texts,
        rig.token(),
        Vec::new(),
    );
    let line = |label: &str| {
        report
            .lines
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.clone())
    };
    println!(
        "real claude: T11 schema refused: {main} main-loop requests, {side} others, statuses \
         {statuses:?}, api_refusal {:?}, failures {:?}",
        line("environment.api_refusal"),
        report.failures
    );
    assert_eq!(
        line("environment.api_refused_schema").as_deref(),
        Some("true"),
        "T11"
    );
    assert!(
        report.failures.iter().any(|f| f
            .starts_with("environment: the API refused ENVIRONMENT_SCHEMA")
            && f.contains("API Error: 400 tools.0.custom.input_schema: placeholder")),
        "T11: {:#?}",
        report.failures
    );
    // Review run 3: the same refusal seen only in the debug log (the
    // detail and the transcript rid of the refusal's words), and an
    // excerpt that holds the token, from the refused job's own outputs.
    let refusal_words = |text: &str| {
        text.replace("API Error: 400", "API Note")
            .replace("invalid_request_error", "placeholder_kind")
    };
    let mut debug_only = refused.clone();
    debug_only.result = Err("a placeholder detail".to_owned());
    debug_only.transcript = debug_only
        .transcript
        .as_deref()
        .map(|t| refusal_words(&String::from_utf8_lossy(t)).into_bytes());
    // claude's debug log of the refused job names the API's error
    // (`API error (attempt 1/11): 400 ... invalid_request_error ...`).
    let report = live::report(&[debug_only], &texts, rig.token(), Vec::new());
    let line = |label: &str| {
        report
            .lines
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.clone())
    };
    println!(
        "real claude: T11 schema refused, debug only: api_refusal {:?}",
        line("environment.api_refusal")
    );
    assert!(
        line("environment.api_refusal").is_some_and(|l| l.starts_with("debug log: ")
            && l.contains("invalid_request_error")
            && l.contains("tools.0.custom.input_schema: placeholder refusal of a test")),
        "T11: {:?}",
        report.lines
    );
    assert!(
        report.failures.iter().any(|f| f
            .starts_with("environment: the API refused ENVIRONMENT_SCHEMA")
            && f.contains("debug log: ")),
        "T11: {:#?}",
        report.failures
    );
    let mut with_token = refused.clone();
    with_token.transcript = with_token.transcript.as_deref().map(|t| {
        String::from_utf8_lossy(t)
            .replace(
                "placeholder refusal of a test",
                &format!("placeholder refusal of a test {}", rig.token()),
            )
            .into_bytes()
    });
    let report = live::report(&[with_token], &texts, rig.token(), Vec::new());
    let shown = report
        .lines
        .iter()
        .map(|(l, v)| format!("{l}: {v}"))
        .chain(report.failures.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!shown.contains(rig.token()), "T11: the token in the report");
    let refusal = report
        .lines
        .iter()
        .find(|(l, _)| l == "environment.api_refusal")
        .map(|(_, v)| v.clone());
    println!("real claude: T11 schema refused, token in the excerpt: api_refusal {refusal:?}");
    assert_eq!(
        refusal.as_deref(),
        Some("withheld: the excerpt from the transcript holds the token"),
        "T11"
    );
    assert!(
        report.failures.iter().any(|f| f
            .starts_with("environment: the API refused ENVIRONMENT_SCHEMA")
            && f.ends_with("withheld: the excerpt from the transcript holds the token")),
        "T11: {:#?}",
        report.failures
    );
    drop(refusing);

    // The turn bound: a script that never ends, at the live run's
    // `--max-turns`.
    let turns = live::MAX_TURNS as usize;
    let endless: Vec<Turn> = (0..2 * turns + 4).map(|_| bash("true")).collect();
    let fake = live_fake("turns", &texts, endless);
    let agent = live_agent(rig, &observed, &texts, &fake);
    let job = live::fix(&agent, &observed, &rig.evidence, &rig.git);
    let (main, side, statuses) = fake_counts(&fake);
    let record = job.record.clone().expect("a record");
    println!(
        "real claude: T11 max-turns {turns}: {main} main-loop requests, {side} others, \
         subtype {:?}, num_turns {:?}, status {}, outcome {:?}",
        record.subtype, record.num_turns, record.status, job.result
    );
    assert_eq!(record.subtype.as_deref(), Some("error_max_turns"), "T11");
    assert!(job.result.is_err(), "T11: a job at the turn bound fails");
    assert_eq!(side, 0, "T11: {statuses:?}");
    assert_eq!(
        main, turns,
        "T11: main-loop requests at --max-turns {turns}"
    );
    drop((agent, fake));

    // The retry bound: every main-loop request answered `529`.
    let fake = live_fake("overloaded", &texts, vec![Turn::Overloaded]);
    let agent = live_agent(rig, &observed, &texts, &fake);
    let started = std::time::Instant::now();
    let job = live::fix(&agent, &observed, &rig.evidence, &rig.git);
    let (main, side, statuses) = fake_counts(&fake);
    println!(
        "real claude: T11 overloaded: {main} main-loop requests, {side} others, statuses \
         {statuses:?}, {:.1} s, outcome {:?}, subtype {:?}",
        started.elapsed().as_secs_f64(),
        job.result,
        job.record.as_ref().and_then(|r| r.subtype.clone())
    );
    assert!(job.result.is_err(), "T11: an overloaded API fails the job");
    assert_eq!(main, 1 + OVERLOADED_RETRIES, "T11: {statuses:?}");
}

/// One environment job (ADR-072, D11) on the fake answering `script`:
/// the builder over the rig's repository, its playbook a placeholder
/// whose system text carries the fake's marker, the claude exec observed
/// as T11's. Returns the port's answer, the fake, the playbook and the
/// builder's record.
fn env_session(
    rig: &Rig,
    tag: &str,
    script: Vec<Turn>,
    request: &EnvironmentRequest,
) -> (
    Result<ProposalReport, JobFailure>,
    FakeApi,
    Playbook,
    Option<JobRecord>,
) {
    let marker = random_marker();
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fake = FakeApi::new(
        base.join(format!("bacc-env-{tag}-{}-{}", std::process::id(), next())),
        marker.clone(),
        script,
        false,
    );
    let playbook = Playbook {
        id: "env".to_owned(),
        version: "1".to_owned(),
        system: format!(
            "Placeholder system text for a no-model test, marker {marker}. Answer with the \
             structured output."
        ),
        task: "Placeholder task for a no-model test (env): follow the scripted turns.".to_owned(),
    };
    let debug = rig.config_on(&fake.path, &[]);
    let config = BuilderConfig {
        repo: debug.repo,
        access: debug.access,
        playbook: playbook.clone(),
        environment: match debug.pods {
            boneli_agent_claude_code::Pods::Own(environment) => environment,
            boneli_agent_claude_code::Pods::Provided(_) => panic!("own pods"),
        },
        binary: debug.binary,
        egress_socket: debug.egress_socket,
        proxy_port: debug.proxy_port,
        shim_path: debug.shim_path,
        model: debug.model,
        max_turns: 40,
        limits: Limits {
            wall_ms: 120_000,
            output_bytes: 1 << 20,
        },
        max_job_cost_micro_usd: debug.max_job_cost_micro_usd,
    };
    let observed = Observed::new(&rig.sandbox, live::base_url_env());
    let builder = ClaudeCodeBuilder::new(config, &rig.git, &observed, &rig.evidence)
        .unwrap_or_else(|e| panic!("builder: {e}"));
    let answer = builder.propose_environment(request);
    let record = builder.records().last().cloned();
    (answer, fake, playbook, record)
}

/// The environment request of T13: attempt 2, after a counted refusal as
/// the build hands it over (one sentence, ADR-072 D13), with the last
/// configuration.
fn env_request(rig: &Rig) -> EnvironmentRequest {
    EnvironmentRequest {
        commit: rig.git.base.clone(),
        attempt: 2,
        policy: AgentPolicy {
            platform: "linux/amd64".to_owned(),
            egress: vec!["registry.npmjs.org:443".to_owned()],
            images: vec![CatalogueImage {
                image: "library/node".to_owned(),
                digest: format!("sha256:{}", "e1".repeat(32)),
            }],
            max_pod: PodLimits {
                memory_bytes: 1 << 30,
                processes: 256,
                cpu_millis: 2_000,
                workspace_bytes: 64 << 20,
                workspace_inodes: 10_000,
                tmp_bytes: 256 << 20,
                shm_bytes: 64 << 20,
            },
            max_command: Limits {
                wall_ms: 600_000,
                output_bytes: 1 << 20,
            },
        },
        runners: vec!["node:test".to_owned(), "vitest".to_owned()],
        previous: vec![AttemptFeedback {
            attempt: 1,
            config: EvidenceRef::parse(&format!("sha256:{}", "ab".repeat(32))).expect("ref"),
            refusal: AttemptRefusal::Unsound(Unsound {
                rule: JudgeRule::Counted,
                suite: None,
                detail: "run 1: the runner's own checks found that the suite commands do not \
                         run every repository test exactly once"
                    .to_owned(),
            }),
            passed: Vec::new(),
            refused_hosts: vec!["github.com:443".to_owned()],
            refused_hosts_left_out: 0,
        }],
        last_config: Some(b"name = \"app\"\n".to_vec()),
    }
}

/// A `StructuredOutput` turn of the environment schema's four members.
fn env_output(kind: &str, config: &str, suites: Vec<(&str, &str)>, question: &str) -> Turn {
    let mut object = boneli_json::Object::new();
    object.insert("kind", kind);
    object.insert("config", config);
    object.insert(
        "suites",
        boneli_json::Value::Array(
            suites
                .into_iter()
                .map(|(name, runner)| {
                    let mut plan = boneli_json::Object::new();
                    plan.insert("name", name);
                    plan.insert("runner", runner);
                    boneli_json::Value::Object(plan)
                })
                .collect(),
        ),
    );
    object.insert("question", question);
    Turn::Tool("StructuredOutput", boneli_json::Value::Object(object))
}

/// What every session of an answering job must show in test `t`: `turns`
/// requests and nothing else, no connection the fake could not read, no
/// `CONNECT`, and no request body that holds the token (it travels in
/// the `authorization` header only, ADR-053 D3).
fn check_answer_session(t: &str, what: &str, rig: &Rig, fake: &FakeApi, turns: usize) {
    let (main, side, statuses) = fake_counts(fake);
    println!(
        "real claude: {t} {what}: {main} main-loop requests, {side} others, statuses \
         {statuses:?}"
    );
    assert!(fake.broken().is_empty(), "{t} {what}: {:?}", fake.broken());
    assert!(
        fake.connects().is_empty(),
        "{t} {what}: {:?}",
        fake.connects()
    );
    assert_eq!((main, side), (turns, 0), "{t} {what}: {statuses:?}");
    for exchange in fake.exchanges() {
        assert!(
            !String::from_utf8_lossy(&exchange.body).contains(rig.token()),
            "{t} {what}: a request body holds the token"
        );
    }
}

/// T13 (ADR-072, D11): the environment job of `ClaudeCodeBuilder` on the
/// pinned binary, on the fake: a proposal (after a turn that reads the
/// request file, which must be the request `environment_request_json`
/// gives, with neither the token nor a playbook text in it), with the
/// report naming its transcript and the schema sent as the
/// `StructuredOutput` tool's input schema; a question; eight outputs the
/// schema refuses (three from review run 1, five blank texts from run 2),
/// each handed back to the model by claude's own check and followed by a
/// valid one; a plan with a runner the request does not offer, passed to
/// the build as written; and an output the schema admits and the adapter
/// refuses (a configuration within 262,144 characters but over 262,144
/// bytes), which fails the job after claude ran with the transcript named
/// and the cost charged.
fn real_claude_runs_the_environment_job(rig: &Rig) {
    let request = env_request(rig);
    let (answer, fake, playbook, record) = env_session(
        rig,
        "proposal",
        vec![
            bash("cat /tmp/boneli/request.json"),
            env_output(
                "proposal",
                "name = \"app\"\n",
                vec![("unit", "node:test")],
                "",
            ),
        ],
        &request,
    );
    check_answer_session("T13", "proposal", rig, &fake, 2);
    let record = record.expect("a record");
    println!(
        "real claude: T13 proposal: outcome {:?}, status {}, num_turns {:?}",
        answer.as_ref().map(|r| &r.proposal),
        record.status,
        record.num_turns
    );
    let report = answer.unwrap_or_else(|f| panic!("T13 proposal: {f:?}"));
    assert_eq!(
        report.proposal,
        EnvironmentProposal::Config {
            bytes: b"name = \"app\"\n".to_vec(),
            suites: vec![SuitePlan {
                suite: "unit".to_owned(),
                runner: "node:test".to_owned(),
            }],
        },
        "T13"
    );
    assert_eq!(record.job, JobKind::Environment, "T13");
    // The report names the stored transcript (ADR-069; ADR-072, D11).
    assert_eq!(
        Some(&report.transcript),
        record.transcript.clone().map(Transcript::Stored).as_ref(),
        "T13"
    );
    // claude hands the schema to the API as its StructuredOutput tool's
    // input schema, unchanged.
    let schema = boneli_json::parse(
        ENVIRONMENT_SCHEMA.as_bytes(),
        &boneli_json::Limits::new(1 << 16, 16, 1 << 12).expect("limits"),
    )
    .expect("the schema");
    let sent: Vec<boneli_json::Value> = fake
        .main_requests()
        .iter()
        .filter_map(|(_, body)| {
            body.get("tools")
                .and_then(boneli_json::Value::as_array)?
                .iter()
                .find(|t| {
                    t.get("name").and_then(boneli_json::Value::as_str) == Some("StructuredOutput")
                })
                .and_then(|t| t.get("input_schema"))
                .cloned()
        })
        .collect();
    println!(
        "real claude: T13 StructuredOutput tool in {} of {} main-loop requests, schema as sent: {}",
        sent.len(),
        fake.main_requests().len(),
        sent.first()
            .map(|v| boneli_json::to_string(v).unwrap_or_default())
            .unwrap_or_default()
    );
    assert!(!sent.is_empty(), "T13: no StructuredOutput tool");
    assert!(sent.iter().all(|v| *v == schema), "T13: the schema as sent");
    let results = fake.tool_results();
    assert_eq!(results.len(), 1, "T13: {results:?}");
    let expected = environment_request_json(&rig.repo, &request).expect("request");
    assert_eq!(results[0].2.trim_end(), expected, "T13: the request file");
    for text in [rig.token(), &playbook.system, &playbook.task] {
        assert!(
            !results[0].2.contains(text),
            "T13: the request file holds the token or a playbook text"
        );
    }
    drop(fake);

    let (answer, fake, _, _) = env_session(
        rig,
        "question",
        vec![env_output(
            "question",
            "",
            Vec::new(),
            "The tests need Node 18, which the catalogue lacks. May I use it?",
        )],
        &request,
    );
    check_answer_session("T13", "question", rig, &fake, 1);
    assert_eq!(
        answer
            .map(|r| r.proposal)
            .map_err(|f| f.detail().to_owned()),
        Ok(EnvironmentProposal::Question {
            text: "The tests need Node 18, which the catalogue lacks. May I use it?".to_owned()
        }),
        "T13"
    );
    drop(fake);

    // Review run 1 of PR #275, finding 2: outputs the schema refuses
    // (a proposal that also asks, a proposal without plans, a question of
    // 1,025 characters, over its 1,024 but within the adapter's 4,096
    // bytes, and from review run 2 blank texts in the domain's sense) are
    // handed back to the model by claude's own check, and the job ends
    // with the next, valid output.
    let valid = env_output(
        "proposal",
        "name = \"app\"\n",
        vec![("unit", "node:test")],
        "",
    );
    let long = "q".repeat(1_025);
    for (tag, wrong) in [
        (
            "variant",
            env_output(
                "proposal",
                "name = \"app\"\n",
                vec![("unit", "node:test")],
                "none",
            ),
        ),
        (
            "empty-plans",
            env_output("proposal", "name = \"app\"\n", Vec::new(), ""),
        ),
        (
            "long-question",
            env_output("question", "", Vec::new(), &long),
        ),
        // Review run 2: texts the domain calls blank, whitespace or
        // default ignorable only, as the question and as the configuration.
        (
            "blank-question-nel",
            env_output("question", "", Vec::new(), "\u{85}"),
        ),
        (
            "blank-question-zwsp",
            env_output("question", "", Vec::new(), "\u{200B}"),
        ),
        (
            "blank-question-tag",
            env_output("question", "", Vec::new(), "\u{E0041}"),
        ),
        (
            "blank-config-shy",
            env_output("proposal", "\u{AD}", vec![("unit", "node:test")], ""),
        ),
        (
            "blank-config-filler",
            env_output("proposal", "\u{3164}", vec![("unit", "node:test")], ""),
        ),
    ] {
        let (answer, fake, _, _) = env_session(rig, tag, vec![wrong, valid.clone()], &request);
        let results = fake.tool_results();
        println!("real claude: T13 schema {tag}: tool results {results:?}");
        check_answer_session("T13", tag, rig, &fake, 2);
        assert_eq!(results.len(), 1, "T13 {tag}: {results:?}");
        assert!(results[0].1, "T13 {tag}: not an error: {results:?}");
        assert!(
            results[0]
                .2
                .contains("Output does not match required schema"),
            "T13 {tag}: {results:?}"
        );
        let proposal = answer
            .map(|r| r.proposal)
            .map_err(|f| f.detail().to_owned());
        println!("real claude: T13 schema {tag}: outcome {proposal:?}");
        assert!(
            matches!(proposal, Ok(EnvironmentProposal::Config { .. })),
            "T13 {tag}: {proposal:?}"
        );
        drop(fake);
    }

    // Plans the build cannot plant reach it as written: its `Check`
    // refuses them with feedback for another attempt (D11).
    let (answer, fake, _, _) = env_session(
        rig,
        "unplantable",
        vec![env_output(
            "proposal",
            "x = 1\n",
            vec![("unit", "jest")],
            "",
        )],
        &request,
    );
    check_answer_session("T13", "unplantable", rig, &fake, 1);
    assert_eq!(
        answer
            .map(|r| r.proposal)
            .map_err(|f| f.detail().to_owned()),
        Ok(EnvironmentProposal::Config {
            bytes: b"x = 1\n".to_vec(),
            suites: vec![SuitePlan {
                suite: "unit".to_owned(),
                runner: "jest".to_owned(),
            }],
        }),
        "T13 unplantable"
    );
    drop(fake);

    // A configuration within the schema's 262,144 characters but over the
    // adapter's 262,144 bytes fails the job after claude ran.
    let wide = "é".repeat(131_073);
    let (answer, fake, _, record) = env_session(
        rig,
        "config-bytes",
        vec![env_output(
            "proposal",
            &wide,
            vec![("unit", "node:test")],
            "",
        )],
        &request,
    );
    check_answer_session("T13", "config-bytes", rig, &fake, 1);
    let failure = answer.expect_err("T13: refused");
    println!("real claude: T13 config-bytes: {}", failure.detail());
    assert!(
        failure
            .detail()
            .contains("config is 262146 bytes, over 262144"),
        "T13 config-bytes: {failure:?}"
    );
    assert!(
        matches!(failure.transcript(), Transcript::Stored(_)),
        "T13 config-bytes"
    );
    assert_eq!(
        Some(failure.cost_micro_usd()),
        record.map(|r| r.charged_micro_usd),
        "T13 config-bytes"
    );
}

/// A `StructuredOutput` turn of the root cause schema with these
/// citations: path, line and quote.
fn root_cause_output(citations: &[(&str, u32, &str)]) -> Turn {
    let mut object = boneli_json::Object::new();
    object.insert("analysis", "A placeholder analysis.");
    object.insert(
        "citations",
        boneli_json::Value::Array(
            citations
                .iter()
                .map(|&(path, line, quote)| {
                    let mut citation = boneli_json::Object::new();
                    citation.insert("path", path);
                    citation.insert("line", boneli_json::Value::from(u64::from(line)));
                    citation.insert("quote", quote);
                    boneli_json::Value::Object(citation)
                })
                .collect(),
        ),
    );
    Turn::Tool("StructuredOutput", boneli_json::Value::Object(object))
}

/// One root cause job on the fake answering `script`, with the test that
/// adds [`live::TEST_PATH`]. Returns the port's answer, the fake and the
/// job's record.
fn root_cause_session(
    rig: &Rig,
    tag: &str,
    script: Vec<Turn>,
) -> (
    Result<RootCauseReport, JobFailure>,
    FakeApi,
    Option<JobRecord>,
) {
    let marker = random_marker();
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fake = FakeApi::new(
        base.join(format!(
            "bacc-cause-{tag}-{}-{}",
            std::process::id(),
            next()
        )),
        marker.clone(),
        script,
        false,
    );
    let mut config = rig.config_on(&fake.path, &[]);
    config.playbooks = marked_playbooks(&marker).0;
    config.max_turns = 40;
    let observed = Observed::new(&rig.sandbox, live::base_url_env());
    let agent = ClaudeCodeAgent::new(config, &rig.git, &observed, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let answer = agent.analyze_root_cause(&RootCauseRequest {
        ticket: ticket("real"),
        base: rig.git.base.clone(),
        test: b"test".to_vec(),
    });
    let record = agent.records().last().cloned();
    (answer, fake, record)
}

/// The citations of a root cause answer as `(path, line, quote)`, or the
/// failure's detail.
fn cited(answer: &Result<RootCauseReport, JobFailure>) -> Result<Vec<(&str, u32, &str)>, &str> {
    match answer {
        Ok(report) => Ok(report
            .citations
            .iter()
            .map(|c| (c.path.as_str(), c.line, c.quote.as_str()))
            .collect()),
        Err(failure) => Err(failure.detail()),
    }
}

/// T15 (ADR-128): a root cause answer that cites the reproduction test is
/// handed back to the agent by claude's own check, because the job's
/// schema excludes that one path, and the port gets the corrected answer.
///
/// The API is told the rule in every request: the `StructuredOutput`
/// tool's input schema is [`root_cause_schema`] of the test's path. The
/// arms: the two answers of the evidence of #455 by their form (two
/// verified citations and one of the test; three verified and two of the
/// test), corrected after one more turn; an answer that cites only the
/// test, then an empty list, both refused, then a citation of the base; an
/// agent that never corrects, which claude ends after 5 refused answers; and
/// a wrong quote and a path that is nowhere, which reach the port as
/// answered, for the citation gate to judge.
fn real_claude_refuses_a_citation_of_the_test(rig: &Rig) {
    const REFUSED: &str = "Output does not match required schema";
    let test = live::TEST_PATH;
    let notes = ("notes.txt", 1, "one");
    let a = live::ROOT_CAUSE_CITATION;
    let app = ("src/app.js", 1, "module.exports = 2;");
    let own = (test, 1, "assert notes");

    let schema = boneli_json::parse(
        root_cause_schema(Some(test)).as_bytes(),
        &boneli_json::Limits::new(1 << 16, 16, 1 << 12).expect("limits"),
    )
    .expect("the schema");
    // Every main-loop request offers the tool with exactly that schema.
    let check_schema = |what: &str, fake: &FakeApi| {
        let requests = fake.main_requests();
        let sent: Vec<&boneli_json::Value> = requests
            .iter()
            .filter_map(|(_, body)| {
                body.get("tools")
                    .and_then(boneli_json::Value::as_array)?
                    .iter()
                    .find(|t| {
                        t.get("name").and_then(boneli_json::Value::as_str)
                            == Some("StructuredOutput")
                    })
                    .and_then(|t| t.get("input_schema"))
            })
            .collect();
        assert_eq!(
            sent.len(),
            requests.len(),
            "T15 {what}: a request without the tool"
        );
        assert!(!sent.is_empty(), "T15 {what}: no request");
        assert!(
            sent.iter().all(|v| **v == schema),
            "T15 {what}: the schema as sent"
        );
        boneli_json::to_string(sent[0]).expect("serialize")
    };

    for (tag, first, corrected, refused_at) in [
        (
            "case1",
            vec![notes, a, own],
            vec![notes, a],
            vec!["/citations/2/path"],
        ),
        (
            "case2",
            vec![notes, a, own, own, app],
            vec![notes, a, app],
            vec!["/citations/2/path", "/citations/3/path"],
        ),
    ] {
        let script = vec![root_cause_output(&first), root_cause_output(&corrected)];
        let (answer, fake, record) = root_cause_session(rig, tag, script);
        let results = fake.tool_results();
        println!(
            "real claude: T15 {tag}: tool results {results:?}, outcome {:?}, num_turns {:?}",
            cited(&answer),
            record.as_ref().and_then(|r| r.num_turns)
        );
        check_answer_session("T15", tag, rig, &fake, 2);
        let sent = check_schema(tag, &fake);
        if tag == "case1" {
            println!("real claude: T15 schema as sent: {sent}");
            assert!(sent.contains("base commit"), "T15: {sent}");
            assert!(sent.contains("Never the reproduction test"), "T15: {sent}");
        }
        assert_eq!(results.len(), 1, "T15 {tag}: {results:?}");
        assert!(results[0].1, "T15 {tag}: not an error: {results:?}");
        assert!(results[0].2.contains(REFUSED), "T15 {tag}: {results:?}");
        for at in refused_at {
            let named = format!("{at}: must NOT be valid");
            assert!(results[0].2.contains(&named), "T15 {tag}: {results:?}");
        }
        assert_eq!(cited(&answer), Ok(corrected), "T15 {tag}");
    }

    let (answer, fake, _) = root_cause_session(
        rig,
        "only-the-test",
        vec![
            root_cause_output(&[own]),
            root_cause_output(&[]),
            root_cause_output(&[a]),
        ],
    );
    let results = fake.tool_results();
    println!(
        "real claude: T15 only-the-test: tool results {results:?}, outcome {:?}",
        cited(&answer)
    );
    check_answer_session("T15", "only-the-test", rig, &fake, 3);
    check_schema("only-the-test", &fake);
    assert_eq!(results.len(), 2, "T15 only-the-test: {results:?}");
    for ((_, is_error, text), wanted) in results.iter().zip([
        "/citations/0/path: must NOT be valid",
        "/citations: must NOT have fewer than 1 items",
    ]) {
        assert!(is_error, "T15 only-the-test: {results:?}");
        assert!(text.contains(REFUSED), "T15 only-the-test: {results:?}");
        assert!(text.contains(wanted), "T15 only-the-test: {results:?}");
    }
    assert_eq!(cited(&answer), Ok(vec![a]), "T15 only-the-test");
    drop(fake);

    // Claude Code's own bound on refused answers, not one of the adapter.
    let script = (0..8).map(|_| root_cause_output(&[notes, own])).collect();
    let (answer, fake, record) = root_cause_session(rig, "never-corrected", script);
    let record = record.expect("a record");
    println!(
        "real claude: T15 never-corrected: subtype {:?}, num_turns {:?}, outcome {:?}",
        record.subtype,
        record.num_turns,
        cited(&answer)
    );
    check_answer_session("T15", "never-corrected", rig, &fake, 5);
    check_schema("never-corrected", &fake);
    assert_eq!(
        record.subtype.as_deref(),
        Some("error_max_structured_output_retries"),
        "T15 never-corrected"
    );
    let failure = answer.expect_err("T15 never-corrected: the job fails");
    assert!(
        matches!(failure.transcript(), Transcript::Stored(_)),
        "T15 never-corrected: {failure:?}"
    );
    assert_eq!(
        failure.cost_micro_usd(),
        record.charged_micro_usd,
        "T15 never-corrected"
    );
    drop(fake);

    let judged = vec![
        a,
        ("src/a.js", 1, "nowhere in this file"),
        ("src/absent.js", 1, "x"),
    ];
    let (answer, fake, _) =
        root_cause_session(rig, "judged-by-the-gate", vec![root_cause_output(&judged)]);
    let results = fake.tool_results();
    println!(
        "real claude: T15 judged-by-the-gate: tool results {results:?}, outcome {:?}",
        cited(&answer)
    );
    check_answer_session("T15", "judged-by-the-gate", rig, &fake, 1);
    check_schema("judged-by-the-gate", &fake);
    assert!(results.is_empty(), "T15 judged-by-the-gate: {results:?}");
    assert_eq!(cited(&answer), Ok(judged), "T15 judged-by-the-gate");
}

/// How often the pinned build retries a request the API answers `529`:
/// its default `maxRetries` (10, read in the binary; the adapter sets no
/// `CLAUDE_CODE_MAX_RETRIES`), measured by T11.
const OVERLOADED_RETRIES: usize = 10;

/// The checks on the pinned binary, one after another on one rig: the
/// rig pulls `node:22` and seals the 400 MB binary, which costs minutes,
/// so the checks share it instead of each making its own. Every check
/// runs, a failed one included, and each prints its name with `passed`
/// or `FAILED`; the test fails naming every check that failed.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_CLAUDE_CODE_BINARY"]
fn real_claude_in_the_pod() {
    let rig = real_rig();
    let checks: [(&str, Check); 12] = [
        (
            "T1 real_claude_version_in_the_pod",
            real_claude_version_in_the_pod,
        ),
        (
            "T2 real_claude_loads_nothing_from_the_project",
            real_claude_loads_nothing_from_the_project,
        ),
        (
            "T5 real_claude_runs_on_a_read_only_layer",
            real_claude_runs_on_a_read_only_layer,
        ),
        (
            "T6 real_claude_ignores_a_planted_git",
            real_claude_ignores_a_planted_git,
        ),
        (
            "T7 real_claude_ignores_planted_user_sources",
            real_claude_ignores_planted_user_sources,
        ),
        (
            "T8 real_claude_refuses_cross_session_messages",
            real_claude_refuses_cross_session_messages,
        ),
        (
            "T9 real_claude_keeps_the_working_directory",
            real_claude_keeps_the_working_directory,
        ),
        (
            "T10 real_claude_does_not_compact",
            real_claude_does_not_compact,
        ),
        (
            "T11 real_claude_runs_the_live_jobs",
            real_claude_runs_the_live_jobs,
        ),
        (
            "T12 real_claude_descendants_cannot_reach_its_output",
            real_claude_descendants_cannot_reach_its_output,
        ),
        (
            "T13 real_claude_runs_the_environment_job",
            real_claude_runs_the_environment_job,
        ),
        (
            "T15 real_claude_refuses_a_citation_of_the_test",
            real_claude_refuses_a_citation_of_the_test,
        ),
    ];
    let mut failed = Vec::new();
    for (name, check) in checks {
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| check(&rig)));
        println!(
            "real claude: {name}: {}",
            if outcome.is_ok() { "passed" } else { "FAILED" }
        );
        if outcome.is_err() {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "failed: {failed:?}");
}

/// T14 (ADR-098): the pinned binary in a replica's agent pod, on the fake
/// Messages API, as the pod's user (999, the database image's, as every
/// shipped replica's pod runs; every check above ran as 1000). Its Bash
/// commands see the run's `DATABASE_URL` through the workload file, the
/// seed in that copy, what setup wrote into `/workspace` and none of what
/// it left in `/tmp` and `/dev/shm`, and the job's diff holds its own
/// line only.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY, BONELI_EGRESS_BINARY and BONELI_CLAUDE_CODE_BINARY"]
fn real_claude_in_a_replica_pod() {
    use super::replica_pod::{ReplicaRig, SETUP_WRITES, fixture_with};

    let rig = ReplicaRig::new(
        "real",
        &fixture_with(SETUP_WRITES, ""),
        real_binary(),
        &this_pin(),
    );
    let provider = rig.provider(false, None);
    let marker = random_marker();
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fake = FakeApi::new(
        base.join(format!(
            "bacc-fake-replica-{}-{}",
            std::process::id(),
            next()
        )),
        marker.clone(),
        vec![
            bash("printf '%s\\n' \"$DATABASE_URL\""),
            bash("ls -A /tmp /dev/shm; cat /workspace/setup.out; id -u"),
            bash("/usr/local/bin/node /workspace/probe.js \"${DATABASE_URL##*/}\" seeded"),
            bash("printf 'checked\\n' >> notes.txt"),
            Turn::Text("done".to_owned()),
        ],
        false,
    );
    let wired = Wired::new(&rig.linux, Edit::default(), "");
    let (playbooks, system) = marked_playbooks(&marker);
    let mut config = rig.config(&provider, &fake.path, playbooks);
    config.max_turns = 40;
    let agent = ClaudeCodeAgent::new(config, &rig.git, &wired, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let written = agent.write_fix(&rig.fix("real"));
    for e in fake.exchanges() {
        println!(
            "real claude: T14: {} -> {} (turn {:?})",
            e.line, e.status, e.turn
        );
    }
    let results: Vec<(bool, String)> = fake
        .tool_results()
        .into_iter()
        .map(|(_, e, t)| (e, t))
        .collect();
    for (is_error, text) in &results {
        println!("real claude: T14: tool result is_error={is_error}: {text:?}");
    }
    assert!(fake.broken().is_empty(), "{:?}", fake.broken());
    let written = written.unwrap_or_else(|e| panic!("write_fix: {}", e.detail()));
    let given = provider
        .given
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let url = given[0]
        .iter()
        .find(|(n, _)| n == "DATABASE_URL")
        .map(|(_, v)| v.clone())
        .expect("the run's DATABASE_URL");
    assert_eq!(results.len(), 4, "{results:?}");
    assert!(results.iter().all(|(e, _)| !e), "{results:?}");
    assert_eq!(results[0].1.trim(), url);
    let listing = &results[1].1;
    assert!(listing.contains("set-up"), "{listing}");
    assert!(!listing.contains("leftover"), "{listing}");
    assert_eq!(listing.trim().lines().last(), Some("999"), "{listing}");
    assert_eq!(results[2].1.trim(), "ok");
    assert_eq!(
        rig.read_after(&written.content, "notes.txt").as_deref(),
        Some(&b"one\nchecked\n"[..])
    );
    assert_eq!(rig.read_after(&written.content, "setup.out"), None);
    let transcript = rig.transcript(&agent.records()[0]);
    assert!(!transcript.contains(&system));
    assert!(!transcript.contains(&rig.token_text));
}

// ------------------------------------------------------------ the probe job

/// The rig of the probe job (ADR-115, D1) for `case::probe`: the pinned
/// binary sealed, the rig's repository its own two files only (the job
/// never sees it).
pub(crate) fn probe_rig() -> Rig {
    let started = std::time::Instant::now();
    let rig = Rig::with_binary("probe", real_binary(), &this_pin(), &[]);
    println!(
        "probe job: sealed the pinned {VERSION} {} binary in {:.1} s",
        this_pin().platform,
        started.elapsed().as_secs_f64()
    );
    rig
}

/// What one probe job left on the fake, beside the port's answer.
pub(crate) struct ProbeSeen {
    /// The guesser's record of the job, if the claude exec ran.
    pub(crate) record: Option<JobRecord>,
    /// Every request body the fake answered, as text.
    pub(crate) bodies: Vec<String>,
    /// The tool names of each main-loop request, in order.
    pub(crate) tools: Vec<Vec<String>>,
    /// The `model` of each main-loop request.
    pub(crate) models: Vec<String>,
    /// The tool results the model got back: `(id, is_error, text)`.
    pub(crate) results: Vec<(String, bool, String)>,
    /// The playbook the job ran with, a placeholder carrying the fake's
    /// marker.
    pub(crate) playbook: Playbook,
}

/// One probe job of `ClaudeCodeGuesser` on the pinned binary and the fake
/// (ADR-115, D1 and D5): under `--model model`, the fake reads the request
/// file with `Read` and answers `paths` through the structured output.
/// It checks what every probe job must show: the two scripted main-loop
/// requests and no other, no connection the fake could not read, no
/// `CONNECT`, the schema sent as the `StructuredOutput` tool's input
/// schema, and no request body holding the token.
pub(crate) fn probe_job(
    rig: &Rig,
    tag: &str,
    model: &str,
    paths: &[&str],
    request: &GuessRequest,
) -> (Result<GuessReport, JobFailure>, ProbeSeen) {
    let marker = random_marker();
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let mut answer = boneli_json::Object::new();
    answer.insert(
        "paths",
        boneli_json::Value::Array(paths.iter().map(|p| (*p).into()).collect()),
    );
    let fake = FakeApi::new(
        base.join(format!(
            "bacc-probe-{tag}-{}-{}",
            std::process::id(),
            next()
        )),
        marker.clone(),
        vec![
            read(REQUEST_FILE),
            Turn::Tool("StructuredOutput", boneli_json::Value::Object(answer)),
        ],
        false,
    );
    let playbook = Playbook {
        id: "guess".to_owned(),
        version: "1".to_owned(),
        system: format!(
            "Placeholder system text for a no-model test, marker {marker}. Answer with the \
             structured output."
        ),
        task: "Placeholder task for a no-model test (guess): follow the scripted turns.".to_owned(),
    };
    let debug = rig.config_on(&fake.path, &[]);
    let config = GuesserConfig {
        access: debug.access,
        playbook: playbook.clone(),
        environment: match debug.pods {
            boneli_agent_claude_code::Pods::Own(environment) => environment,
            boneli_agent_claude_code::Pods::Provided(_) => panic!("own pods"),
        },
        binary: debug.binary,
        egress_socket: debug.egress_socket,
        proxy_port: debug.proxy_port,
        shim_path: debug.shim_path,
        model: model.to_owned(),
        // The probe's own `--max-turns` (bench::probe's PROBE_MAX_TURNS).
        max_turns: 4,
        limits: Limits {
            wall_ms: 120_000,
            output_bytes: 1 << 20,
        },
        max_job_cost_micro_usd: debug.max_job_cost_micro_usd,
    };
    let observed = Observed::new(&rig.sandbox, live::base_url_env());
    let guesser = ClaudeCodeGuesser::new(config, &observed, &rig.evidence)
        .unwrap_or_else(|e| panic!("guesser: {e}"));
    let answer = guesser.guess_paths(request);
    let record = guesser.records().last().cloned();
    let (main, side, statuses) = fake_counts(&fake);
    println!(
        "probe job {tag}: {main} main-loop requests, {side} others, statuses {statuses:?}, \
         outcome {}",
        match &answer {
            Ok(report) => format!(
                "{} paths, {} µUSD",
                report.paths.len(),
                report.cost_micro_usd
            ),
            Err(f) => format!("failed: {}", f.detail()),
        }
    );
    assert!(fake.broken().is_empty(), "{tag}: {:?}", fake.broken());
    assert!(fake.connects().is_empty(), "{tag}: {:?}", fake.connects());
    assert_eq!((main, side), (2, 0), "{tag}: {statuses:?}");
    let bodies: Vec<String> = fake
        .exchanges()
        .iter()
        .map(|e| String::from_utf8_lossy(&e.body).into_owned())
        .collect();
    for body in &bodies {
        assert!(
            !body.contains(rig.token()),
            "{tag}: a request body holds the token"
        );
    }
    let schema = boneli_json::parse(
        GUESS_SCHEMA.as_bytes(),
        &boneli_json::Limits::new(1 << 16, 16, 1 << 12).expect("limits"),
    )
    .expect("the schema");
    let mut tools = Vec::new();
    let mut models = Vec::new();
    for (_, body) in fake.main_requests() {
        let listed = body
            .get("tools")
            .and_then(boneli_json::Value::as_array)
            .map(<[boneli_json::Value]>::to_vec)
            .unwrap_or_default();
        for tool in &listed {
            if tool.get("name").and_then(boneli_json::Value::as_str) == Some("StructuredOutput") {
                assert_eq!(
                    tool.get("input_schema"),
                    Some(&schema),
                    "{tag}: the schema as sent"
                );
            }
        }
        tools.push(
            listed
                .iter()
                .filter_map(|t| t.get("name").and_then(boneli_json::Value::as_str))
                .map(str::to_owned)
                .collect(),
        );
        models.push(
            body.get("model")
                .and_then(boneli_json::Value::as_str)
                .unwrap_or("")
                .to_owned(),
        );
    }
    let seen = ProbeSeen {
        record,
        bodies,
        tools,
        models,
        results: fake.tool_results(),
        playbook,
    };
    (answer, seen)
}
