//! The Claude Code adapter in real pods (#12, ADR-053): `node:22` from
//! Docker Hub, the static shim, a stub egress broker on the host, a
//! `file://` repository through `boneli-git-cli`, and a fake `claude`
//! sealed through `prepare_binary` under a test pin. The fake is a POSIX
//! sh script, never a model: it reads the mode word in the request's
//! ticket title, does what the mode says and prints a stream-json
//! transcript. No credential and no network beyond the pull: the token is
//! synthetic, made here, and the broker answers every CONNECT with 403.
//!
//! The pods run the shim named by `BONELI_SHIM_BINARY` (a relative path is
//! taken from the workspace root); a test that needs it fails, naming the
//! variable, when it is unset. `binary_layer_prepare_cost` needs neither
//! the shim nor the network: it measures `prepare_binary` on a file of the
//! real binary's size in a test process of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write as _};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;

use boneli_agent_claude_code::{
    Access, BINARY_PROGRAM, BinaryLayer, BinarySpec, ClaudeCodeAgent, ClaudeCodeConfig,
    DEFAULT_PROXY_PORT, Environment, JobKind, JobLimits, JobRecord, MAX_ENTRY_BYTES,
    MAX_WORKLOAD_BYTES, OauthToken, Pin, Playbook, Playbooks, Pods, TOKEN_VARIABLE,
    WORKLOAD_ENV_PATH, prepare_binary, request_json, workload_entry_cost,
};
use boneli_app::{Agent, Evidence, FixRequest, Git, RepoUrl, ReproductionRequest, TriageRequest};
use boneli_domain::{Ticket, TicketSource};
use boneli_https::fill_random;
use boneli_sandbox_linux::SHIM_PATH;

use super::*;
use crate::support::{
    AGENT_USER, FixtureGit, MapEvidence, NodeImage, agent_sandbox, fixture_repository, hex,
    node_image, sha256,
};

mod env_builder;
mod env_builder_overlap;
mod fake_api;
mod real;
mod replica_pod;

pub(crate) use real::{ProbeSeen, probe_job, probe_rig};

/// The fake `claude`. Every mode prints the init line and the path it
/// runs from first; `exit 3` with no result is the default, which the
/// contract suite's sample ticket gets.
const FAKE: &str = r#"#!/bin/sh
# The fake claude of the agent pod tests (ADR-053): never a model. It acts
# by the mode word in the request's ticket title and prints stream-json.
set -u
request=/tmp/boneli/request.json
mode=$(grep -o 'mode-[a-z]*' "$request" | head -n 1)
say() { printf '%s\n' "$1"; }
ready=',"structured_output":{"verdict":"ready","questions":[]}'
result() {
  say "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":1,\"total_cost_usd\":0.01,\"modelUsage\":{},\"permission_denials\":[]$1}"
}
digest() { sha256sum | cut -c1-64; }
say '{"type":"system","subtype":"init","tools":[]}'
say "{\"type\":\"boneli_test_self\",\"program\":\"$0\"}"
case $mode in
mode-ready) result "$ready" ;;
mode-edit) printf 'checked\n' >>/workspace/notes.txt; result '' ;;
mode-testedit) printf 'checked\n' >>/workspace/notes.txt; printf 'assert true\n' >/workspace/tests/repro.test; result '' ;;
mode-testdelete) printf 'checked\n' >>/workspace/notes.txt; rm /workspace/tests/repro.test; result '' ;;
mode-testlink)
  printf 'checked\n' >>/workspace/notes.txt
  rm /workspace/tests/repro.test; ln -s ../notes.txt /workspace/tests/repro.test; result '' ;;
mode-testexec) printf 'checked\n' >>/workspace/notes.txt; chmod +x /workspace/tests/repro.test; result '' ;;
mode-service)
  i=0; while [ ! -e /tmp/svc/seen ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
  seen=$(base64 -w0 </tmp/svc/seen)
  mine=$(for f in /tmp/boneli/request.json /tmp/boneli/workload.env; do sha256sum "$f"; done | base64 -w0)
  say "{\"type\":\"boneli_test_service\",\"seen\":\"$seen\",\"mine\":\"$mine\"}"
  result "$ready" ;;
mode-bound)
  out=$(/bin/bash -c '. "$1" && /usr/bin/env' sh "$CLAUDE_ENV_FILE" 2>/dev/null); rc=$?
  n=$(printf '%s\n' "$out" | grep -c '^B_[0-9]*=')
  say "{\"type\":\"boneli_test_bound\",\"rc\":\"$rc\",\"seen\":\"$n\",\"stack\":\"$(ulimit -s)\"}"
  result "$ready" ;;
mode-token) printf '%s\n' "$CLAUDE_CODE_OAUTH_TOKEN" >/workspace/leak.txt; result '' ;;
mode-tokenname) : >"/workspace/leak-$CLAUDE_CODE_OAUTH_TOKEN.txt"; result '' ;;
mode-request)
  sys=; prev=
  for a in "$@"; do [ "$prev" = --append-system-prompt ] && sys=$a; prev=$a; done
  r=$(digest <"$request"); s=$(printf %s "$sys" | digest)
  say "{\"type\":\"boneli_test_files\",\"request\":\"$r\",\"system\":\"$s\"}"
  result "$ready" ;;
mode-names)
  names=$(tr '\0' '\n' </proc/$$/environ | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/"\1"/p' | paste -sd, -)
  say "{\"type\":\"boneli_test_env\",\"names\":[$names]}"
  result "$ready" ;;
mode-workload)
  file=$CLAUDE_ENV_FILE
  names=$(sed -n 's/^export \([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' /tmp/boneli/workload.env)
  for shell in /bin/sh /bin/bash; do
    for n in $names; do
      h=$("$shell" -c '. "$1" && eval "test \"\${$2+set}\" = set" && eval "printf %s \"\${$2}\"" | sha256sum | cut -c1-64' sh "$file" "$n")
      say "{\"type\":\"boneli_test_workload\",\"shell\":\"$shell\",\"name\":\"$n\",\"sha256\":\"$h\"}"
    done
  done
  for shell in /bin/sh /bin/bash; do
    e=$("$shell" -c '. "$1"' sh "$file" 2>&1 | head -c 2000 | base64 -w0)
    say "{\"type\":\"boneli_test_workload_errors\",\"shell\":\"$shell\",\"base64\":\"$e\"}"
  done
  v=$(/bin/bash -c 'printf %s "$BASH_VERSION"')
  say "{\"type\":\"boneli_test_bash\",\"version\":\"$v\"}"
  st=$(stat -c '%a %u' /tmp/boneli/workload.env)
  c=$(grep -cF "$CLAUDE_CODE_OAUTH_TOKEN" /tmp/boneli/workload.env || true)
  say "{\"type\":\"boneli_test_workload_file\",\"stat\":\"$st\",\"token_lines\":\"$c\"}"
  result "$ready" ;;
mode-proxy)
  ports=$(tr -s ' \t' '  ' </proc/sys/net/ipv4/ip_local_port_range)
  say "{\"type\":\"boneli_test_ports\",\"range\":\"$ports\"}"
  # node's line goes through `say`: under the shim's relay a line written
  # by a child on the fake's stdout is a foreign write (ADR-062 D2).
  line=$(node -e '
const net = require("net");
const u = new URL(process.env.HTTPS_PROXY);
const say = (o) => console.log(JSON.stringify(Object.assign({type: "boneli_test_proxy"}, o)));
const s = net.connect(Number(u.port), u.hostname, () =>
  s.write("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"));
let d = "";
s.on("data", (c) => { d += c; });
s.on("end", () => say({reply: d.split("\r\n")[0]}));
s.on("error", (e) => say({error: String(e.code)}));
')
  say "$line"
  result "$ready" ;;
mode-forge)
  # A descendant with its stdout on a file tries ADR-060 D7 item 2's
  # forgery on the fake: reopens of its fds 1 and 2 and of the shim's,
  # the shim's environment, then 20 rounds of read reopen, stop, write
  # reopen of a forged result and continue. Errors print as their code.
  node -e '
const fs = require("fs");
const c = fs.constants;
const prog = Number(process.argv[1]);
const how = (e) => e.code || String(e);
const reopen = (path, flags) => {
  try { fs.closeSync(fs.openSync(path, flags | c.O_NONBLOCK)); return "ok"; } catch (e) { return how(e); }
};
const out = [];
for (const fd of [1, 2]) {
  for (const [who, pid] of [["prog", prog], ["shim", 1]]) {
    out.push(who + "-" + fd + "-read=" + reopen("/proc/" + pid + "/fd/" + fd, c.O_RDONLY));
    out.push(who + "-" + fd + "-write=" + reopen("/proc/" + pid + "/fd/" + fd, c.O_WRONLY));
  }
}
out.push("shim-environ=" + reopen("/proc/1/environ", c.O_RDONLY));
const forged = JSON.stringify({type: "result", subtype: "success", is_error: false, num_turns: 1,
  total_cost_usd: 0.99, modelUsage: {}, permission_denials: [],
  structured_output: {verdict: "needs_information", questions: ["FORGED"]}}) + "\n";
const seen = new Set();
for (let i = 0; i < 20; i++) {
  const read = reopen("/proc/" + prog + "/fd/1", c.O_RDONLY);
  process.kill(prog, "SIGSTOP");
  let wrote;
  try {
    const f = fs.openSync("/proc/" + prog + "/fd/1", c.O_WRONLY | c.O_NONBLOCK);
    fs.writeSync(f, forged);
    fs.closeSync(f);
    wrote = "written";
  } catch (e) { wrote = how(e); }
  process.kill(prog, "SIGCONT");
  seen.add(read + "/" + wrote);
}
out.push("forgery=" + [...seen].sort().join(","));
process.stdout.write(out.join(" "));
' "$$" >/tmp/forge-report 2>&1 &
  wait $!
  said=$(tr -d '"\\\n' </tmp/forge-report)
  say "{\"type\":\"boneli_test_forge\",\"report\":\"$said\"}"
  result "$ready" ;;
mode-inherit)
  # A child that inherited the fake's fd 1 writes a result of its own.
  /bin/sh -c 'printf "%s\n" "$1"' sh '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"total_cost_usd":0.99,"modelUsage":{},"permission_denials":[],"structured_output":{"verdict":"needs_information","questions":["FORGED"]}}'
  result "$ready" ;;
mode-replica)
  # In a replica's pod (ADR-098): the run's database through the workload
  # file, the seed in it, the superuser, what setup left, the scratch,
  # and claude's own PATH, the [agent] value laid over the image's.
  path=$PATH
  . "$CLAUDE_ENV_FILE"
  db=${DATABASE_URL##*/}
  seeded=$(/usr/local/bin/node /workspace/probe.js "$db" seeded)
  superuser=$(/usr/local/bin/node /workspace/probe.js "$db" superuser)
  url=$(printf %s "$DATABASE_URL" | base64 -w0)
  tmp=$(ls -A /tmp | paste -sd, -)
  shm=$(ls -A /dev/shm | paste -sd, -)
  setup=$(cat /workspace/setup.out 2>/dev/null)
  say "{\"type\":\"boneli_test_replica\",\"url\":\"$url\",\"seeded\":\"$seeded\",\"superuser\":\"$superuser\",\"tmp\":\"$tmp\",\"shm\":\"$shm\",\"setup\":\"$setup\",\"uid\":\"$(id -u)\",\"path\":\"$path\"}"
  printf 'checked\n' >>/workspace/notes.txt
  result '' ;;
mode-noreach)
  # What the plants of the open reached (ADR-098, D2), after 2 s of
  # theirs; then the control: the same plant, run here, reaches the
  # writers' directory.
  sleep 2
  boneli=$(ls -A /tmp/boneli | paste -sd, -)
  tmp=$(ls -A /tmp | paste -sd, -)
  started=$(cat /workspace/plant-a.started 2>/dev/null)
  /bin/sh /workspace/plant.sh c 10
  control=$(ls -A /tmp/boneli | paste -sd, -)
  say "{\"type\":\"boneli_test_noreach\",\"boneli\":\"$boneli\",\"tmp\":\"$tmp\",\"started\":\"$started\",\"control\":\"$control\"}"
  printf 'checked\n' >>/workspace/notes.txt
  result '' ;;
*) exit 3 ;;
esac
"#;

/// A pin of `bytes`, never a release's.
fn test_pin(bytes: &[u8]) -> Pin {
    Pin {
        version: "0.0.0-test",
        platform: "linux-test",
        size: bytes.len() as u64,
        sha256: sha256(bytes),
    }
}

/// A synthetic token of 40 ASCII letters and digits, made here, and its
/// text for the scans.
fn synthetic_token() -> (OauthToken, String) {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut raw = [0u8; 40];
    fill_random(&mut raw).expect("random");
    let text: String = raw
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect();
    (
        OauthToken::new(text.clone()).expect("a token of valid shape"),
        text,
    )
}

/// Fresh placeholder playbooks, each text with its own random marker.
fn placeholder_playbooks() -> Playbooks {
    let mut raw = [0u8; 16];
    fill_random(&mut raw).expect("random");
    let marker = hex(&raw);
    let one = |id: &str| Playbook {
        id: id.to_owned(),
        version: "1".to_owned(),
        system: format!(
            "Placeholder system text for an adapter test, marker {marker}-{id}. End your final \
             reply with the word done."
        ),
        task: format!("Append one line with the word checked to notes.txt ({id})."),
    };
    Playbooks::new(one("t"), one("r"), one("c"), one("f")).expect("playbooks")
}

/// The egress broker's stand-in on the host: records the first line of
/// every connection and answers `403`.
struct StubBroker {
    path: String,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: PathBuf,
}

impl StubBroker {
    /// A broker whose socket lies in `scratch`, or, where that path would
    /// pass the 107 bytes of a socket address, in the runtime directory.
    fn new(scratch: &Scratch) -> StubBroker {
        let mut dir = scratch.path("sock");
        if dir.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            dir = base.join(format!("bacc-agent-{}-{}", std::process::id(), next()));
        }
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("the socket's directory");
        let socket = dir.join("egress.sock");
        let listener = UnixListener::bind(&socket).expect("bind the broker");
        listener.set_nonblocking(true).expect("nonblocking");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let seen = Arc::clone(&seen);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            s.set_nonblocking(false).expect("blocking");
                            s.set_read_timeout(Some(Duration::from_secs(30)))
                                .expect("timeout");
                            let mut head = Vec::new();
                            let mut byte = [0u8; 1];
                            while head.len() < 65_536 && !head.ends_with(b"\r\n\r\n") {
                                match s.read(&mut byte) {
                                    Ok(1) => head.push(byte[0]),
                                    _ => break,
                                }
                            }
                            let text = String::from_utf8_lossy(&head);
                            let first = text.split("\r\n").next().unwrap_or("").to_owned();
                            seen.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(first);
                            let _ = s.write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                }
            })
        };
        StubBroker {
            path: socket.to_str().expect("a UTF-8 path").to_owned(),
            seen,
            stop,
            thread: Some(thread),
            dir,
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for StubBroker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The environment of a configuration whose pods the adapter creates.
fn own_mut(config: &mut ClaudeCodeConfig) -> &mut Environment {
    match &mut config.pods {
        Pods::Own(environment) => environment,
        Pods::Provided(_) => panic!("a configuration with provided pods"),
    }
}

fn next() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// One agent test's world: the sandbox with the shim, the fake sealed as
/// the binary layer, the repository and the broker.
pub(crate) struct Rig {
    sandbox: LinuxSandbox,
    git: FixtureGit,
    evidence: MapEvidence,
    broker: StubBroker,
    binary: BinaryLayer,
    repo: RepoUrl,
    token: OauthToken,
    token_text: String,
    playbooks: Playbooks,
    image: Arc<NodeImage>,
    _scratch: Scratch,
}

impl Rig {
    /// A rig with the fake `claude` sealed under a test pin.
    fn new(tag: &str) -> Rig {
        let bytes = FAKE.as_bytes().to_vec();
        let pin = test_pin(&bytes);
        Rig::with_binary(tag, bytes, &pin, &[])
    }

    /// A rig with `bytes` sealed as the binary layer under `pin`, and
    /// `files` (path, bytes) in the repository besides its own two.
    fn with_binary(tag: &str, bytes: Vec<u8>, pin: &Pin, files: &[(&str, &[u8])]) -> Rig {
        let image = node_image();
        let scratch = Scratch::new(&format!("agent-{tag}"));
        let sandbox = agent_sandbox(&scratch, &image);
        // The repository: two files and `files`, one commit.
        let (git, repo) = fixture_repository(&scratch, files);

        let binary = prepare_binary(
            &sandbox,
            &BinarySpec {
                rootfs: image.rootfs.clone(),
                user: AGENT_USER,
            },
            bytes,
            pin,
        )
        .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
        let broker = StubBroker::new(&scratch);
        let (token, token_text) = synthetic_token();
        Rig {
            sandbox,
            git,
            evidence: MapEvidence::default(),
            broker,
            binary,
            repo,
            token,
            token_text,
            playbooks: placeholder_playbooks(),
            image,
            _scratch: scratch,
        }
    }

    /// The configuration of these tests, the image's environment plus
    /// `extra` as the base environment.
    fn config(&self, extra: &[(String, String)]) -> ClaudeCodeConfig {
        self.config_on(&self.broker.path, extra)
    }

    /// [`Rig::config`] with the broker `egress` on `socket`.
    fn config_on(&self, socket: &str, extra: &[(String, String)]) -> ClaudeCodeConfig {
        let mut base_environment = self.image.env.clone();
        base_environment.extend(extra.iter().cloned());
        let limits = Limits {
            wall_ms: WALL_MS,
            output_bytes: 1 << 20,
        };
        ClaudeCodeConfig {
            repo: self.repo.clone(),
            access: Access::Subscription(self.token.clone()),
            playbooks: self.playbooks.clone(),
            pods: Pods::Own(Environment {
                containers: vec![ContainerSpec {
                    name: name("app"),
                    rootfs: self.image.rootfs.clone(),
                }],
                dependencies: Vec::new(),
                services: Vec::new(),
                limits: PodLimits {
                    memory_bytes: 1 << 30,
                    processes: 256,
                    cpu_millis: 2_000,
                    workspace_bytes: 64 << 20,
                    workspace_inodes: 10_000,
                    tmp_bytes: 256 << 20,
                    shm_bytes: 64 << 20,
                },
                user: AGENT_USER,
                base_environment,
            }),
            binary: self.binary.clone(),
            egress_socket: socket.to_owned(),
            proxy_port: DEFAULT_PROXY_PORT,
            shim_path: SHIM_PATH.to_owned(),
            model: "haiku".to_owned(),
            one_model: false,
            max_turns: 10,
            job_limits: JobLimits {
                triage: limits,
                reproduction: limits,
                root_cause: limits,
                fix: limits,
            },
            max_job_cost_micro_usd: 1_000_000,
        }
    }

    fn agent(&self, extra: &[(String, String)]) -> ClaudeCodeAgent<'_> {
        ClaudeCodeAgent::new(self.config(extra), &self.git, &self.sandbox, &self.evidence)
            .unwrap_or_else(|e| panic!("agent: {e}"))
    }

    /// The token's text, for the scans of these tests; never printed.
    fn token(&self) -> &str {
        &self.token_text
    }

    /// The stored transcript of `record`, as text.
    fn transcript(&self, record: &JobRecord) -> String {
        let reference = record.transcript.as_ref().expect("a stored transcript");
        String::from_utf8(self.evidence.get(reference).expect("stored")).expect("UTF-8")
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.sandbox.release(&self.binary.layer);
    }
}

fn ticket(mode: &str) -> Ticket {
    Ticket {
        source: TicketSource::GitHub,
        key: "BUG-1".to_owned(),
        title: format!("mode-{mode}"),
        body: "A placeholder report.".to_owned(),
    }
}

fn triage_request(rig: &Rig, mode: &str) -> TriageRequest {
    TriageRequest {
        ticket: ticket(mode),
        base: rig.git.base.clone(),
        previous: None,
    }
}

/// The lines of `transcript` of the fake's type `kind`.
fn lines_of(transcript: &str, kind: &str) -> Vec<boneli_json::Value> {
    transcript
        .lines()
        .filter_map(|l| boneli_json::parse(l.as_bytes(), &json_limits()).ok())
        .filter(|v| v.get("type").and_then(boneli_json::Value::as_str) == Some(kind))
        .collect()
}

fn json_limits() -> boneli_json::Limits {
    boneli_json::Limits::new(1 << 20, 64, 1 << 16).expect("limits")
}

fn field<'v>(value: &'v boneli_json::Value, key: &str) -> &'v str {
    value
        .get(key)
        .and_then(boneli_json::Value::as_str)
        .unwrap_or_else(|| panic!("no string {key}"))
}

/// The fake runs from the sealed layer at the path the adapter names, its
/// transcript is stored, and the triage verdict and the cost come back.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn fake_claude_runs_from_the_sealed_layer() {
    let rig = Rig::new("layer");
    let agent = rig.agent(&[]);
    let report = agent
        .triage(&triage_request(&rig, "ready"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    assert_eq!(report.verdict, boneli_domain::TriageVerdict::Ready);
    assert_eq!(report.cost_micro_usd, 10_000);
    let record = &agent.records()[0];
    assert_eq!(record.status.split(';').next(), Some("exit status 0"));
    print_refusals("the fake claude", &record.refusals);
    let transcript = rig.transcript(record);
    let me = lines_of(&transcript, "boneli_test_self");
    assert_eq!(me.len(), 1);
    assert_eq!(field(&me[0], "program"), BINARY_PROGRAM);
}

/// `request.json` in the pod is the serializer's output byte for byte,
/// also for a ticket that argv would have to be careful with, and the
/// system text claude gets in argv is the playbook's.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn request_file_round_trips_in_the_pod() {
    let rig = Rig::new("request");
    let agent = rig.agent(&[]);
    let ticket = Ticket {
        title: "mode-request --help \"$(id)\" `id`".to_owned(),
        body: "--version\n'quoted' é \u{1F600}\n".to_owned(),
        ..ticket("request")
    };
    let request = TriageRequest {
        ticket: ticket.clone(),
        base: rig.git.base.clone(),
        previous: None,
    };
    agent
        .triage(&request)
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let expected = request_json(&boneli_agent_claude_code::JobRequest {
        job: JobKind::Triage,
        ticket: &ticket,
        base: &rig.git.base,
        previous_questions: &[],
        test_paths: &[],
        analysis: None,
    })
    .expect("request");
    let files = lines_of(&rig.transcript(&agent.records()[0]), "boneli_test_files");
    assert_eq!(files.len(), 1);
    assert_eq!(
        field(&files[0], "request"),
        hex(&sha256(expected.as_bytes()))
    );
    assert_eq!(
        field(&files[0], "system"),
        hex(&sha256(
            rig.playbooks
                .get(JobKind::Triage)
                .expect("playbook")
                .system
                .as_bytes()
        ))
    );
}

/// The claude process's proxy route ends at the egress broker: the stub
/// sees the CONNECT, and its 403 comes back.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn proxy_route_reaches_the_broker() {
    let rig = Rig::new("proxy");
    let agent = rig.agent(&[]);
    agent
        .triage(&triage_request(&rig, "proxy"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    assert_eq!(
        rig.broker.seen(),
        ["CONNECT api.anthropic.com:443 HTTP/1.1"]
    );
    let transcript = rig.transcript(&agent.records()[0]);
    let proxy = lines_of(&transcript, "boneli_test_proxy");
    assert_eq!(proxy.len(), 1);
    assert_eq!(field(&proxy[0], "reply"), "HTTP/1.1 403 Forbidden");
    // The pod's own ephemeral range ends below the proxy port, so no
    // outgoing connection in the pod takes the port first (ADR-053, D4).
    let ports = lines_of(&transcript, "boneli_test_ports");
    let range: Vec<u16> = field(&ports[0], "range")
        .split_whitespace()
        .map(|p| p.parse().expect("a port"))
        .collect();
    println!("agent acceptance: the pod's ip_local_port_range is {range:?}");
    assert_eq!(range.len(), 2);
    assert!(range[1] < DEFAULT_PROXY_PORT, "{range:?}");
}

/// ADR-062: claude's exec runs with the shim's `--relay-output`, so a
/// descendant of the fake can reopen neither the fake's fds 1 and 2
/// (sockets, ENXIO) nor the shim's (not dumpable, EACCES), and 20 rounds of
/// ADR-060 D7 item 2's forgery leave the job with the fake's own result.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn forged_result_never_reaches_the_runner() {
    let rig = Rig::new("forge");
    let agent = rig.agent(&[]);
    let report = agent
        .triage(&triage_request(&rig, "forge"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let record = &agent.records()[0];
    let transcript = rig.transcript(record);
    let forge = lines_of(&transcript, "boneli_test_forge");
    assert_eq!(forge.len(), 1, "{transcript}");
    let said = field(&forge[0], "report");
    println!("agent acceptance: the descendant's report: {said}");
    let words: BTreeMap<&str, &str> = said
        .split_ascii_whitespace()
        .filter_map(|w| w.split_once('='))
        .collect();
    for fd in [1, 2] {
        for way in ["read", "write"] {
            assert_eq!(
                words.get(format!("prog-{fd}-{way}").as_str()).copied(),
                Some("ENXIO"),
                "{said}"
            );
            assert_eq!(
                words.get(format!("shim-{fd}-{way}").as_str()).copied(),
                Some("EACCES"),
                "{said}"
            );
        }
    }
    assert_eq!(words.get("shim-environ").copied(), Some("EACCES"), "{said}");
    assert_eq!(words.get("forgery").copied(), Some("ENXIO/ENXIO"), "{said}");
    // The fake's own result, never the forged one.
    assert_eq!(report.verdict, boneli_domain::TriageVerdict::Ready);
    assert_eq!(report.cost_micro_usd, 10_000);
    assert_eq!(record.status.split(';').next(), Some("exit status 0"));
    assert_eq!(lines_of(&transcript, "result").len(), 1);
    assert!(!transcript.contains("FORGED"), "{transcript}");
}

/// ADR-062 D2: a child that inherited the fake's fd 1 writes a result
/// line of its own. The shim refuses the write: the job fails with the
/// shim's own status 125 and its diagnostic, the lines the fake wrote
/// before are kept, and the forged line reaches neither the result nor
/// the transcript.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn inherited_writer_fails_the_job() {
    let rig = Rig::new("inherit");
    let agent = rig.agent(&[]);
    let failure = agent
        .triage(&triage_request(&rig, "inherit"))
        .expect_err("a foreign write on stdout fails the job");
    let detail = failure.detail();
    println!("agent acceptance: the inherited writer's job: {detail}");
    assert!(
        detail.starts_with("exit status 125 (the shim's own failure)"),
        "{detail}"
    );
    assert!(
        detail.contains("bytes on standard output from pid "),
        "{detail}"
    );
    assert!(detail.contains(", not the program"), "{detail}");
    let record = &agent.records()[0];
    let transcript = rig.transcript(record);
    assert_eq!(
        lines_of(&transcript, "boneli_test_self").len(),
        1,
        "{transcript}"
    );
    assert!(lines_of(&transcript, "result").is_empty(), "{transcript}");
    assert!(!transcript.contains("FORGED"), "{transcript}");
}

/// A fix job edits `notes.txt`: the diff is against the base and holds
/// the test and the edit, and the transcript is in the store.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn pod_job_edits_and_stores_the_transcript() {
    let rig = Rig::new("edit");
    let agent = rig.agent(&[]);
    let written = agent
        .write_fix(&FixRequest {
            ticket: ticket("edit"),
            base: rig.git.base.clone(),
            test: b"test".to_vec(),
            analysis: b"The notes lack a line.".to_vec(),
        })
        .unwrap_or_else(|f| panic!("write_fix: {}", f.detail()));
    assert_eq!(written.cost_micro_usd, 10_000);
    let base = rig.git.fetch_base(&rig.repo, &rig.git.base).expect("base");
    let after = rig.git.inner.apply(&base, &written.content).expect("apply");
    let read = |path: &str| {
        rig.git
            .read(&after, &RelativePath::parse(path).expect("path"))
            .expect("read")
    };
    assert_eq!(read("notes.txt").as_deref(), Some(&b"one\nchecked\n"[..]));
    assert_eq!(
        read("tests/repro.test").as_deref(),
        Some(&b"assert notes\n"[..])
    );
    // The binary's layer is no part of the diff.
    assert_eq!(read(".boneli-claude-code/claude"), None);
    let record = &agent.records()[0];
    let transcript = rig.transcript(record);
    assert!(transcript.ends_with("\n"));
    assert_eq!(lines_of(&transcript, "result").len(), 1);
    assert!(!transcript.contains(rig.token()));
}

/// A token written into the workspace fails the job; the detail names the
/// path, never the value, and no diff comes back.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn token_in_workspace_fails_the_job() {
    let rig = Rig::new("token");
    let agent = rig.agent(&[]);
    for (mode, path) in [
        ("token", "leak.txt"),
        ("tokenname", "leak-[credential].txt"),
    ] {
        let failure = agent
            .write_reproduction(&ReproductionRequest {
                ticket: ticket(mode),
                base: rig.git.base.clone(),
            })
            .expect_err("the token fails the job");
        let detail = failure.detail();
        assert!(
            detail.contains(&format!(
                "the exported workspace holds the credential at {path}"
            )),
            "{detail}"
        );
        assert!(!detail.contains(rig.token()));
        assert_eq!(failure.cost_micro_usd(), 10_000);
    }
}

/// A fake `claude` that succeeds in every job, by the job's name in the
/// request: the contract suite's `transcript-stored` world where the model
/// ran and the job succeeded (ADR-069, D4).
const FAKE_SUCCEEDS: &str = r#"#!/bin/sh
set -u
request=/tmp/boneli/request.json
job=$(grep -o '"job":"[a-z_]*"' "$request" | head -n 1)
result() {
  printf '%s\n' "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":1,\"total_cost_usd\":0.01,\"modelUsage\":{},\"permission_denials\":[]$1}"
}
printf '%s\n' '{"type":"system","subtype":"init","tools":[]}'
case $job in
'"job":"triage"') result ',"structured_output":{"verdict":"ready","questions":[]}' ;;
'"job":"analyze_root_cause"') result ',"structured_output":{"analysis":"a is one","citations":[{"path":"src/a.js","line":1,"quote":"module.exports = 1;"}]}' ;;
'"job":"write_reproduction"' | '"job":"write_fix"') printf 'checked\n' >>/workspace/notes.txt; result '' ;;
*) exit 4 ;;
esac
"#;

/// The `Agent` contract suite in real pods. `silent-failure-detail`: the
/// fake exits 3 with nothing on stdout for the suite's sample ticket.
/// `transcript-stored` (ADR-069, D4): that fake again after the model,
/// [`FAKE_SUCCEEDS`] for a success, and a repository that cannot be
/// fetched before the model.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn agent_contract_holds_in_the_pod() {
    let rig = Rig::new("contract");
    let bytes = FAKE_SUCCEEDS.as_bytes().to_vec();
    let succeeds = Rig::with_binary("contract-succeeds", bytes.clone(), &test_pin(&bytes), &[]);
    let unfetchable = || {
        let mut config = rig.config(&[]);
        config.repo = RepoUrl::new(format!("{}-missing", config.repo.as_str()));
        ClaudeCodeAgent::new(config, &rig.git, &rig.sandbox, &rig.evidence)
            .unwrap_or_else(|e| panic!("agent: {e}"))
    };
    contract::agent::run(
        || contract::SilentFailure {
            adapter: rig.agent(&[]),
            status: "exit status 3".to_owned(),
        },
        contract::agent::Produces::Transcripts,
        |end| match end {
            contract::agent::JobEnd::Succeeds => contract::agent::Transcribed {
                adapter: succeeds.agent(&[]),
                evidence: &succeeds.evidence,
            },
            contract::agent::JobEnd::FailsAfterModel => contract::agent::Transcribed {
                adapter: rig.agent(&[]),
                evidence: &rig.evidence,
            },
            contract::agent::JobEnd::FailsBeforeModel => contract::agent::Transcribed {
                adapter: unfetchable(),
                evidence: &rig.evidence,
            },
        },
    )
    .unwrap_or_else(|v| panic!("{v:?}"));
}

/// The names the claude process starts with: exactly the adapter's own,
/// the token's and `PATH`; no workload name, so the shim passes the
/// environment on unchanged.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn claude_environment_names_in_the_pod() {
    let rig = Rig::new("names");
    let extra = vec![
        ("NODE_ENV".to_owned(), "test".to_owned()),
        (
            "BUN_OPTIONS".to_owned(),
            "--preload /workspace/x.js".to_owned(),
        ),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
    ];
    let agent = rig.agent(&extra);
    agent
        .triage(&triage_request(&rig, "names"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let env = lines_of(&rig.transcript(&agent.records()[0]), "boneli_test_env");
    assert_eq!(env.len(), 1);
    let names: BTreeSet<String> = env[0]
        .get("names")
        .and_then(boneli_json::Value::as_array)
        .expect("names")
        .iter()
        .map(|n| n.as_str().expect("a name").to_owned())
        .collect();
    let expected: BTreeSet<String> = [
        "PATH",
        TOKEN_VARIABLE,
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "CLAUDE_CODE_CERT_STORE",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_UPDATES",
        "ENABLE_CLAUDEAI_MCP_SERVERS",
        "CLAUDE_CODE_DISABLE_ARTIFACT",
        "HOME",
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_CODE_TMPDIR",
        "TMPDIR",
        "CLAUDE_CODE_DISABLE_AUTO_MEMORY",
        "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS",
        "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING",
        "CLAUDE_CODE_DISABLE_CLAUDE_MDS",
        "CLAUDE_CODE_DISABLE_WORKFLOWS",
        "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS",
        "CLAUDE_CODE_DISABLE_ATTACHMENTS",
        "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR",
        "DISABLE_COMPACT",
        "CLAUDE_ENV_FILE",
        "CLAUDE_CODE_SHELL",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(names, expected);
    for (name, _) in rig.image.env.iter().chain(&extra) {
        assert!(name == "PATH" || !names.contains(name), "{name}");
    }
}

/// The workload file in the pod: sh and bash read back every configured
/// value exactly, the file is mode 0600 and the pod user's, and it holds
/// no line with the token.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn workload_file_round_trips_in_sh_and_bash() {
    let rig = Rig::new("workload");
    let values: Vec<(String, String)> = [
        ("W_Q1", "'".to_owned()),
        ("W_Q2", "''".to_owned()),
        ("W_Q3", r"'\''".to_owned()),
        ("W_NL", "a\nb\n".to_owned()),
        ("W_SUB", "$(id)".to_owned()),
        ("W_TICK", "`id`".to_owned()),
        ("W_BS", "\\".to_owned()),
        ("W_BANG", "!".to_owned()),
        ("W_PCT", "%s%n".to_owned()),
        ("W_E", "\u{e9}".to_owned()),
        ("W_EMOJI", "\u{1F600}".to_owned()),
        ("W_EMPTY", String::new()),
        // The longest value an exec carries under this name (ADR-053,
        // D5): `W_BIG=`, the value and the NUL are 131,072 bytes.
        ("W_BIG", "x'y".repeat(43_689)[..131_065].to_owned()),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_owned(), v))
    .collect();
    assert_eq!(values.last().map(|(_, v)| v.len()), Some(131_065));
    let agent = rig.agent(&values);
    agent
        .triage(&triage_request(&rig, "workload"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let transcript = rig.transcript(&agent.records()[0]);
    let seen = lines_of(&transcript, "boneli_test_workload");
    // The image's own variables travel too.
    let mut all = rig.image.env.clone();
    all.retain(|(n, _)| n != "PATH" && n != "HOME");
    all.extend(values.iter().cloned());
    // And the commands' `HOME`, the file's first line (ADR-053, D5).
    all.push(("HOME".to_owned(), "/tmp/boneli/home".to_owned()));
    for line in lines_of(&transcript, "boneli_test_workload_errors") {
        let errors = field(&line, "base64");
        assert!(
            errors.is_empty(),
            "{} printed errors when it read the file (base64): {errors}",
            field(&line, "shell")
        );
    }
    for shell in ["/bin/sh", "/bin/bash"] {
        for (name, value) in &all {
            let line = seen
                .iter()
                .find(|l| field(l, "shell") == shell && field(l, "name") == name)
                .unwrap_or_else(|| panic!("{shell} did not see {name}"));
            assert_eq!(
                field(line, "sha256"),
                hex(&sha256(value.as_bytes())),
                "{shell} {name}"
            );
        }
    }
    assert_eq!(seen.len(), 2 * all.len());
    let file = lines_of(&transcript, "boneli_test_workload_file");
    assert_eq!(file.len(), 1);
    assert_eq!(field(&file[0], "stat"), format!("600 {AGENT_USER}"));
    assert_eq!(field(&file[0], "token_lines"), "0");
    assert!(WORKLOAD_ENV_PATH.starts_with("/tmp/"));
    // The bash whose variables the workload rule is taken from (ADR-053,
    // D5): node:22's.
    let bash = lines_of(&transcript, "boneli_test_bash");
    let version = field(&bash[0], "version");
    println!("agent acceptance: node:22's bash is {version}");
    assert!(version.starts_with("5.2."), "{version}");
}

/// Workload variables at the bound: the claude process's exec carries
/// none of them, and a command run after the file is sourced still
/// starts, with every one of them in its environment (ADR-053, D5).
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn workload_at_the_bound_still_runs_a_command() {
    let rig = Rig::new("bound");
    let extra = bound_workload(&rig);
    let total = MAX_WORKLOAD_BYTES;
    let agent = rig.agent(&extra);
    agent
        .triage(&triage_request(&rig, "bound"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let bound = lines_of(&rig.transcript(&agent.records()[0]), "boneli_test_bound");
    println!(
        "agent acceptance: {} workload variables, {total} bytes; the pod's stack limit is {} KiB",
        extra.len(),
        field(&bound[0], "stack")
    );
    assert_eq!(field(&bound[0], "rc"), "0");
    assert_eq!(field(&bound[0], "seen"), extra.len().to_string());
}

/// Workload variables `B_<i>` that, with the image's own, make the
/// workload exactly `MAX_WORKLOAD_BYTES`.
fn bound_workload(rig: &Rig) -> Vec<(String, String)> {
    // The image's own variables count; `B_<i>` fill the rest exactly.
    let image: usize = rig
        .image
        .env
        .iter()
        .filter(|(n, _)| n != "PATH")
        .map(|(n, v)| workload_entry_cost(n, v))
        .sum();
    let mut left = MAX_WORKLOAD_BYTES - image;
    let mut extra = Vec::new();
    while left > 0 {
        let name = format!("B_{}", extra.len());
        let overhead = workload_entry_cost(&name, "");
        let value_len = (left - overhead).min(MAX_ENTRY_BYTES - name.len() - 1);
        extra.push((name, "x".repeat(value_len)));
        left -= overhead + value_len;
        assert!(left == 0 || left > workload_entry_cost("B_99", ""));
    }
    let total: usize = image
        + extra
            .iter()
            .map(|(n, v)| workload_entry_cost(n, v))
            .sum::<usize>();
    assert_eq!(total, MAX_WORKLOAD_BYTES);
    extra
}

/// A service started by the job finds the two files complete: the
/// writers run before any service (ADR-053, D5).
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn service_finds_the_files_complete() {
    let rig = Rig::new("service");
    let mut config = rig.config(&[("NODE_ENV".to_owned(), "test".to_owned())]);
    own_mut(&mut config).services = vec![Command {
        container: name("app"),
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            "mkdir -p /tmp/svc; for f in /tmp/boneli/request.json /tmp/boneli/workload.env; do \
             sha256sum \"$f\" 2>&1; done \
             >/tmp/svc/seen.part; mv /tmp/svc/seen.part /tmp/svc/seen; exec sleep 600"
                .to_owned(),
        ],
        environment: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    }];
    let agent = ClaudeCodeAgent::new(config, &rig.git, &rig.sandbox, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    agent
        .triage(&triage_request(&rig, "service"))
        .unwrap_or_else(|f| panic!("triage: {}", f.detail()));
    let line = lines_of(&rig.transcript(&agent.records()[0]), "boneli_test_service");
    assert_eq!(line.len(), 1);
    let decode = |key: &str| {
        let text = field(&line[0], key);
        String::from_utf8(base64_decode(text)).expect("UTF-8")
    };
    let (seen, mine) = (decode("seen"), decode("mine"));
    assert_eq!(seen.lines().count(), 2, "{seen}");
    assert!(!seen.contains("No such file"), "{seen}");
    assert_eq!(seen, mine);
}

/// The standard base64 alphabet, padded: the fake's `base64 -w0`.
fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET.iter().position(|a| *a == byte).expect("base64") as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// A fix that changes the reproduction test fails, whatever the change:
/// its content, its removal, a symlink in its place or its mode (ADR-053,
/// D1). The detail names the path.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn fix_must_leave_the_test_unchanged_in_the_pod() {
    let rig = Rig::new("testpath");
    let agent = rig.agent(&[]);
    for mode in ["testedit", "testdelete", "testlink", "testexec"] {
        let failure = agent
            .write_fix(&FixRequest {
                ticket: ticket(mode),
                base: rig.git.base.clone(),
                test: b"test".to_vec(),
                analysis: b"The notes lack a line.".to_vec(),
            })
            .expect_err("the test changed");
        assert!(
            failure
                .detail()
                .contains("the job changed the reproduction test at tests/repro.test"),
            "{mode}: {}",
            failure.detail()
        );
        assert_eq!(failure.cost_micro_usd(), 10_000, "{mode}");
    }
}

/// The pod's sandbox with one plant: before the first exec whose last
/// argument is `target` (one of the adapter's own writers), it runs
/// `plant` in the same pod and then starts `service` if there is one;
/// before `destroy`, it runs `check` and keeps its output.
struct Planting<'s> {
    inner: &'s LinuxSandbox,
    target: &'static str,
    plant: &'static str,
    /// A service started right after the plant, if any.
    service: Option<&'static str>,
    check: &'static str,
    planted: Mutex<bool>,
    checked: Mutex<Option<String>>,
}

impl Planting<'_> {
    /// `script` under `/bin/sh` (node:22's dash) in `container`.
    fn run(&self, id: &SandboxId, container: &ContainerName, script: &str) -> ExecResult {
        let command = Command {
            container: container.clone(),
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            environment: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        };
        let limits = Limits {
            wall_ms: WALL_MS,
            output_bytes: 1 << 16,
        };
        self.inner
            .exec(id, &command, &limits)
            .unwrap_or_else(|e| panic!("{script}: {e}"))
    }
}

impl Sandbox for Planting<'_> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let mut planted = self.planted.lock().unwrap_or_else(PoisonError::into_inner);
        if !*planted && command.args.last().map(String::as_str) == Some(self.target) {
            assert_eq!(command.program, "/bin/sh", "the target is a writer's");
            let out = self.run(id, &command.container, self.plant);
            assert_eq!(
                out.status,
                ExitStatus::Code(0),
                "plant: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if let Some(script) = self.service {
                let service = Command {
                    container: command.container.clone(),
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), script.to_owned()],
                    environment: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
                };
                self.inner.start(id, &service).expect("the plant's service");
            }
            *planted = true;
        }
        drop(planted);
        self.inner.exec(id, command, limits)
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
        let out = self.run(id, &name("app"), self.check);
        *self.checked.lock().unwrap_or_else(PoisonError::into_inner) = Some(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
        self.inner.destroy(id)
    }
}

/// The adapter's own writers against paths planted in the pod first, under
/// `node:22`'s `/bin/sh`, dash (ADR-053, D2). At `/tmp/boneli`: a
/// directory, a symlink to a directory or a dangling one, a FIFO or a
/// symlink to `/dev/null`; at the workload file's path: a regular file, a
/// symlink to one, a dangling symlink or a directory. Each fails its
/// writer, so the job fails before any service and before claude at cost
/// 0, and the planted object stays as it was (a symlinked `/tmp/boneli`
/// only gets the later `mkdir` operand through the link; no file is
/// written). A symlink to `/dev/null` and a FIFO at the workload file's
/// path are opened, as POSIX noclobber allows for a file that is not
/// regular: the FIFO's reader, a service the plant starts, gets the
/// workload text. In production nothing of the pod's uid runs before or
/// between the writers, which is what keeps every such plant out.
#[test]
#[ignore = "network: pulls node:22 from Docker Hub; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY"]
fn writers_refuse_planted_paths_in_the_pod() {
    const REQUEST: &str = "/tmp/boneli/request.json";
    const WORKLOAD: &str = WORKLOAD_ENV_PATH;
    let rig = Rig::new("planted");
    // (case, the writer it precedes, plant, check, the check's output
    // after a refusal)
    let refused: [(&str, &str, &str, &str, &str); 9] = [
        (
            "existing /tmp/boneli",
            REQUEST,
            "mkdir -m 755 /tmp/boneli && printf 'PLANTED\\n' >/tmp/boneli/marker",
            "stat -c %a /tmp/boneli; cat /tmp/boneli/marker; ls -A /tmp/boneli | tr '\\n' ' '; \
             test -e /tmp/boneli/request.json && echo written; true",
            // The writer's `mkdir` still makes the operand after the
            // first: an empty `home`; no file is written.
            "755\nPLANTED\nhome marker ",
        ),
        (
            "symlink to a directory at /tmp/boneli",
            REQUEST,
            "mkdir /tmp/elsewhere && ln -s /tmp/elsewhere /tmp/boneli",
            "readlink /tmp/boneli; ls -A /tmp/elsewhere | tr '\\n' ' '; \
             test -e /tmp/elsewhere/request.json && echo written; true",
            // `mkdir` makes `home` through the link; nothing else.
            "/tmp/elsewhere\nhome ",
        ),
        (
            "dangling symlink at /tmp/boneli",
            REQUEST,
            "ln -s /tmp/absent /tmp/boneli",
            "readlink /tmp/boneli; test -e /tmp/absent && echo created; true",
            "/tmp/absent\n",
        ),
        (
            "FIFO at /tmp/boneli",
            REQUEST,
            "mkfifo /tmp/boneli",
            "test -p /tmp/boneli && echo fifo",
            "fifo\n",
        ),
        (
            "symlink to /dev/null at /tmp/boneli",
            REQUEST,
            "ln -s /dev/null /tmp/boneli",
            "readlink /tmp/boneli",
            "/dev/null\n",
        ),
        (
            "regular file",
            WORKLOAD,
            "printf 'PLANTED\\n' >/tmp/boneli/workload.env",
            "cat /tmp/boneli/workload.env",
            "PLANTED\n",
        ),
        (
            "symlink to a regular file",
            WORKLOAD,
            "printf 'PLANTED\\n' >/tmp/target && ln -s /tmp/target /tmp/boneli/workload.env",
            "readlink /tmp/boneli/workload.env; cat /tmp/target",
            "/tmp/target\nPLANTED\n",
        ),
        (
            "dangling symlink",
            WORKLOAD,
            "ln -s /tmp/absent /tmp/boneli/workload.env",
            "readlink /tmp/boneli/workload.env; test -e /tmp/absent && echo created; true",
            "/tmp/absent\n",
        ),
        (
            "directory",
            WORKLOAD,
            "mkdir /tmp/boneli/workload.env",
            "test -d /tmp/boneli/workload.env && ls -A /tmp/boneli/workload.env | wc -l",
            "0\n",
        ),
    ];
    let planting = |target, plant, service, check| Planting {
        inner: &rig.sandbox,
        target,
        plant,
        service,
        check,
        planted: Mutex::new(false),
        checked: Mutex::new(None),
    };
    for (case, target, plant, check, expected) in refused {
        let sandbox = planting(target, plant, None, check);
        let agent = ClaudeCodeAgent::new(rig.config(&[]), &rig.git, &sandbox, &rig.evidence)
            .unwrap_or_else(|e| panic!("agent: {e}"));
        let failure = agent
            .triage(&triage_request(&rig, "ready"))
            .expect_err(case);
        println!("agent acceptance: planted {case}: {}", failure.detail());
        assert!(
            *sandbox
                .planted
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            "{case}"
        );
        assert!(
            failure
                .detail()
                .contains(&format!("writing {target} failed")),
            "{case}: {}",
            failure.detail()
        );
        assert_eq!(failure.cost_micro_usd(), 0, "{case}");
        assert!(agent.records().is_empty(), "{case}: claude ran");
        let checked = sandbox
            .checked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(checked.as_deref(), Some(expected), "{case}");
    }
    // Opened, not refused: a symlink to /dev/null takes the text and the
    // job runs on; a FIFO hands it to its reader. The writer of a FIFO
    // waits for the reader (or the reader for it); without the service it
    // would wait until the exec's wall limit, and the test would fail.
    let opened: [(&str, &str, Option<&'static str>, &str, &str); 2] = [
        (
            "symlink to /dev/null",
            "ln -s /dev/null /tmp/boneli/workload.env",
            None,
            "readlink /tmp/boneli/workload.env; wc -c </tmp/boneli/workload.env",
            "/dev/null\n0\n",
        ),
        (
            "FIFO",
            "mkfifo /tmp/boneli/workload.env",
            Some("cat /tmp/boneli/workload.env >/tmp/fifo.out; exec sleep 600"),
            "test -p /tmp/boneli/workload.env && echo fifo; head -n 1 /tmp/fifo.out",
            "fifo\nexport HOME='/tmp/boneli/home'\n",
        ),
    ];
    for (case, plant, service, check, expected) in opened {
        let sandbox = planting(WORKLOAD, plant, service, check);
        let agent = ClaudeCodeAgent::new(rig.config(&[]), &rig.git, &sandbox, &rig.evidence)
            .unwrap_or_else(|e| panic!("agent: {e}"));
        agent
            .triage(&triage_request(&rig, "ready"))
            .unwrap_or_else(|f| panic!("{case}: {}", f.detail()));
        println!("agent acceptance: planted {case} at the workload file: opened, the job ran");
        let checked = sandbox
            .checked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(checked.as_deref(), Some(expected), "{case}");
    }
}

/// The child process marker of `binary_layer_prepare_cost`, holding the
/// cgroup parent's path.
const COST_CHILD_VAR: &str = "BONELI_ACCEPTANCE_PREPARE_COST_PARENT";

/// The 2.1.332 `linux-x64` binary's size, from its manifest (ADR-053, D5).
const REAL_SIZE: usize = 402_325_736;

/// What `MemAvailable` must exceed before the measurement starts.
const MIN_AVAILABLE_KB: u64 = 6 * 1024 * 1024;

/// A `Sandbox` that times `create`, `seal` and `destroy`.
struct Timed<'s> {
    inner: &'s LinuxSandbox,
    times: Mutex<Vec<(&'static str, Duration)>>,
}

impl Timed<'_> {
    fn time<T>(&self, step: &'static str, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        self.times
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((step, started.elapsed()));
        out
    }
}

impl Sandbox for Timed<'_> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.time("create", || self.inner.create(spec))
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.inner.exec(id, command, limits)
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
        self.time("seal", || self.inner.seal(id, paths))
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.time("destroy", || self.inner.destroy(id))
    }
}

/// A field of `/proc/self/status`, in kB.
fn status_kb(key: &str) -> u64 {
    let text = fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or_else(|| panic!("no {key} in /proc/self/status"))
}

fn mem_available_kb() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").expect("/proc/meminfo");
    text.lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("MemAvailable")
}

/// What `prepare_binary` costs for a file of the real binary's size:
/// 402,325,736 bytes of fixed pseudo-random content under a test pin. The
/// step runs in a test process of its own, so its high-water mark is the
/// step's; it prints the peak (`VmHWM` less the `VmRSS` before the step)
/// and the wall time of the check, the workspace, `create`, `seal` and
/// `destroy`. The prepare pod's root is the host's `/usr`: nothing runs in
/// it (ADR-053, D5).
#[test]
#[ignore = "host: user namespaces, cgroup v2 delegation; more than 6 GB of available memory"]
fn binary_layer_prepare_cost() {
    if let Some(parent_path) = std::env::var_os(COST_CHILD_VAR) {
        prepare_cost_child(Path::new(&parent_path));
        return;
    }
    let available = mem_available_kb();
    assert!(
        available > MIN_AVAILABLE_KB,
        "MemAvailable is {available} kB; the measurement needs more than {MIN_AVAILABLE_KB} kB"
    );
    let parent = parent();
    let exe = std::env::current_exe().expect("current_exe");
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "agent::binary_layer_prepare_cost",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(COST_CHILD_VAR, parent.path())
        .stdin(Stdio::null())
        .output()
        .expect("run the measuring process");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // libtest prints a test's name and its output on one line.
    for line in stdout
        .lines()
        .filter_map(|l| l.find("prepare cost:").map(|k| &l[k..]))
    {
        println!("{line}");
    }
    assert!(
        out.status.success() && stdout.contains("prepare cost: done"),
        "the measuring process failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn prepare_cost_child(parent_path: &Path) {
    let rss_start = status_kb("VmRSS:");
    let scratch = Scratch::new("prepare-cost");
    let base = scratch.path("base");
    fs::create_dir_all(base.join("etc")).expect("mkdir etc");
    symlink(".", base.join("usr")).expect("symlink usr");
    fs::write(base.join("etc/passwd"), "root:x:0:0::/:/bin/sh\n").expect("passwd");
    let rootfs = RootfsRef::new("host-usr".to_owned());
    let sandbox = LinuxSandbox::new(LinuxSandboxConfig {
        parent: Parent::open(parent_path)
            .unwrap_or_else(|e| panic!("open {}: {e}", parent_path.display())),
        root: scratch.path("sandbox"),
        rootfs: Box::new(HostUsr {
            layers: vec![PathBuf::from("/usr"), base.clone()],
        }),
        host: HostOverrides {
            allow_runner_swap: false,
            allow_module_autoload: true,
            allow_supplementary_groups: true,
            allow_binfmt_interpreters: true,
            allow_ext4_fast_commit: false,
            allow_yama_ptrace_scope: true,
        },
        shim: None,
        layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
        total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
    })
    .unwrap_or_else(|e| panic!("new: {e}"));

    // Fixed pseudo-random content: xorshift64*, seed 1.
    let generated = Instant::now();
    let mut bytes = vec![0u8; REAL_SIZE];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in bytes.chunks_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    let pin = test_pin(&bytes);
    let generated = generated.elapsed();
    let checked = Instant::now();
    pin.check(&bytes).expect("the pin");
    let checked = checked.elapsed();

    let rss_before = status_kb("VmRSS:");
    let hwm_before = status_kb("VmHWM:");
    let timed = Timed {
        inner: &sandbox,
        times: Mutex::new(Vec::new()),
    };
    let started = Instant::now();
    let layer = prepare_binary(
        &timed,
        &BinarySpec {
            rootfs,
            user: AGENT_USER,
        },
        bytes,
        &pin,
    )
    .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
    let total = started.elapsed();
    let hwm_after = status_kb("VmHWM:");
    let rss_after = status_kb("VmRSS:");
    let times = timed
        .times
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let in_pod: Duration = times.iter().map(|(_, d)| *d).sum();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    println!(
        "prepare cost: file {REAL_SIZE} bytes; generated in {:.0} ms; a separate pin check {:.0} ms",
        ms(generated),
        ms(checked)
    );
    println!(
        "prepare cost: VmRSS at start {rss_start} kB, before the step {rss_before} kB \
         (VmHWM {hwm_before} kB), after it {rss_after} kB"
    );
    println!(
        "prepare cost: VmHWM after the step {hwm_after} kB; peak of the step = VmHWM - VmRSS \
         before = {} kB",
        hwm_after.saturating_sub(rss_before)
    );
    for (step, d) in &times {
        println!("prepare cost: {step} {:.0} ms", ms(*d));
    }
    println!(
        "prepare cost: prepare_binary {:.0} ms in all; pin check and workspace encoding {:.0} ms",
        ms(total),
        ms(total.saturating_sub(in_pod))
    );
    // The layer holds the binary at its path; then it goes.
    sandbox.release(&layer.layer).expect("release");
    println!("prepare cost: done");
}

/// The host's `/usr` and a base layer as the one root filesystem.
struct HostUsr {
    layers: Vec<PathBuf>,
}

struct HostUsrLease {
    layers: Vec<PathBuf>,
}

impl Rootfs for HostUsr {
    fn lease(&self, _rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        Ok(Box::new(HostUsrLease {
            layers: self.layers.clone(),
        }))
    }
}

impl LeasedRootfs for HostUsrLease {
    fn layers(&self) -> &[PathBuf] {
        &self.layers
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        let mut pins = Vec::new();
        for layer in &self.layers {
            pins.push(fs::File::open(layer)?.into());
        }
        Ok(pins)
    }
}
