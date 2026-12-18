//! Agent jobs in replica pods (ADR-098): the Claude Code adapter with
//! `Pods::Provided`, its pods opened by a test-local `JobPods` over the pod
//! adapter of `boneli-replica-toml` on the fixture project
//! `fixtures/replica-node` (`node:22` and `postgres:17`, one npm package
//! through the real `boneli-egress` at prepare), the static shim, the
//! fake `claude` sealed as the binary's layer, and a `file://` repository
//! of the agent's own.
//!
//! - `in_replica_pod`: the fix job reads the run's `DATABASE_URL` through
//!   the workload file, finds the seed in its copy, logs in as the
//!   superuser (ADR-092, D3), sees what setup wrote into `/workspace` and
//!   none of what it left in `/tmp` and `/dev/shm`, runs as the pod's
//!   user, and its diff holds its own change only: no dependency layer, no
//!   binary layer, no file the repository ignores.
//! - `no_process_reaches_the_writers`: the provider's contract (ADR-098,
//!   D2) against three plants that try to write into the writers'
//!   `/tmp/boneli`: a detached child of a setup step, a program the
//!   database server starts with `COPY ... TO PROGRAM`, which lives as
//!   long as the pod, and the `/proc/<pid>/root` of every process either
//!   can see; then the control, the same plant run by the job itself; and
//!   a provider that leaves `/tmp/boneli`, which fails the job before
//!   claude.
//!
//! The pinned binary's run in such a pod is `agent::real`'s
//! `real_claude_in_a_replica_pod`, on this module's rig.

use std::rc::Rc;

use boneli_agent_claude_code::{JobPod, JobPods};
use boneli_app::{
    Broker, ExitStatus, ImageOrigin, ImageRef, LayerRef, PreparedId, Replica, ReplicaPodId,
    SandboxId, WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_domain::RunId;
use boneli_oci::OciImageStore;
use boneli_replica_toml::{AgentExtra, ReplicaPods};

use super::*;
use crate::replica::{
    fixture_config, image_store, linux_sandbox, named_binary, operator, parts, pull_images,
    shim_copy, timed,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};

pub(super) type Replicas = ReplicaPods<OciImageStore, LinuxSandbox, PostgresData<LinuxSandbox>>;

/// What an agent job's pod gets on top of `[limits.run]` in these tests:
/// the pod the agent pod tests run the fake and the pinned binary in
/// (`Rig::config`, 1 GiB and 256 tasks).
pub(super) const EXTRA: AgentExtra = AgentExtra {
    memory_bytes: 1 << 30,
    processes: 256,
};

/// The setup step these tests add: it writes into the workspace, which a
/// job then sees, and into `/tmp` and `/dev/shm`, which the reset after
/// setup removes.
pub(super) const SETUP_WRITES: &str = "[[setup.step]]\ncontainer = \"app\"\n\
run = [\"/bin/sh\", \"-c\", \"echo set-up >/workspace/setup.out && echo x >/tmp/leftover && \
echo x >/dev/shm/leftover\"]\n\
wall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\n\n";

/// Plant (a): a setup step that starts `plant.sh` detached and returns
/// once it ran a round, which it copies into the workspace. It waits up
/// to 50 s of the step's 60 s for that round: on a loaded runner 5 s were
/// once not enough for the detached shell to start.
const SETUP_PLANT: &str = "[[setup.step]]\ncontainer = \"app\"\n\
run = [\"/bin/sh\", \"-c\", \"(/bin/sh /workspace/plant.sh a 2400 </dev/null >/dev/null 2>&1 &) ; \
i=0; while [ ! -s /tmp/plant-a.count ] && [ $i -lt 1000 ]; do sleep 0.05; i=$((i + 1)); done; \
cp /tmp/plant-a.count /workspace/plant-a.started\"]\n\
wall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\n\n";

/// The plant: for `$2` rounds of 50 ms it counts its rounds in
/// `/tmp/plant-$1.count` and writes `planted-$1` into every `/tmp/boneli`
/// it can reach, its own container's and through `/proc/<pid>/root` of
/// every process it can see; it notes how many that is in its first
/// round, in `/tmp/plant-$1.pids`, after that round's count.
const PLANT: &str = "tag=$1; n=0\n\
while [ \"$n\" -lt \"$2\" ]; do\n\
  n=$((n + 1)); echo \"$n\" >/tmp/plant-$tag.count\n\
  [ \"$n\" -eq 1 ] && ls -d /proc/[0-9]* | wc -l >/tmp/plant-$tag.pids\n\
  for d in /tmp/boneli /proc/[0-9]*/root/tmp/boneli; do\n\
    [ -d \"$d\" ] && : >\"$d/planted-$tag\" 2>/dev/null\n\
  done\n\
  sleep 0.05\n\
done\n";

/// Plant (b): a data step in the database container that makes the
/// server, as the superuser an agent pod keeps (ADR-092, D3), start
/// [`PLANT`] with `COPY ... TO PROGRAM`, detached, for 2 minutes: it
/// outlives the step and the open.
fn data_plant() -> String {
    let encoded = base64(PLANT.as_bytes());
    format!(
        "[[data.step]]\ncontainer = \"db\"\n\
         run = [\"/usr/lib/postgresql/17/bin/psql\", \"-X\", \"-q\", \"-v\", \"ON_ERROR_STOP=1\", \
         \"-d\", \"{{seed_url}}\", \"-c\", \"COPY (SELECT 1) TO PROGRAM 'echo {encoded} | \
         /usr/bin/base64 -d >/tmp/plant.sh && (/bin/sh /tmp/plant.sh b 2400 </dev/null \
         >/dev/null 2>&1 &)'\"]\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n"
    )
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..4 {
            if k <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The fixture's configuration with `setup` after its setup step and
/// `data` after its data step.
pub(super) fn fixture_with(setup: &str, data: &str) -> String {
    let text = fixture_config();
    assert_eq!(text.matches("\n[data]\n").count(), 1, "the fixture moved");
    assert_eq!(text.matches("\n[tests]\n").count(), 1, "the fixture moved");
    assert_eq!(text.matches(AGENT_TABLE).count(), 1, "the fixture moved");
    text.replacen("\n[data]\n", &format!("\n{setup}[data]\n"), 1)
        .replacen("\n[tests]\n", &format!("\n{data}[tests]\n"), 1)
        .replacen(
            AGENT_TABLE,
            &format!(
                "[agent]\nenvironment = {{ DATABASE_URL = \"{{database_url}}\", PATH = {AGENT_PATH:?} }}"
            ),
            1,
        )
}

/// The fixture's `[agent]` table.
const AGENT_TABLE: &str = "[agent]\nenvironment = { DATABASE_URL = \"{database_url}\" }";

/// The `PATH` the tests' `[agent]` table sets, which node's image `Env`
/// sets too: laid over it, it comes once (ADR-098, D3).
pub(super) const AGENT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The probe of `mode-replica`: the simple query of the verifier's tests
/// on the database `argv[2]`, `seeded` (the seed's row is in the copy) or
/// `superuser` (the session's role is one); it prints `ok`, `sqlstate
/// <code>`, `auth <n>`, `error <code>` or `timeout`.
fn probe_js() -> String {
    let from = "Buffer.from('user\\0postgres\\0database\\0postgres\\0\\0')";
    let query = crate::verifier::PG_SIMPLE_QUERY;
    assert!(query.contains(from), "the simple query moved");
    format!(
        "{}const SQL = {{\n\
         seeded: \"DO $$BEGIN IF (SELECT count(*) FROM fixture_rows WHERE v = 'seeded') <> 1 \
         THEN RAISE EXCEPTION 'not seeded'; END IF; END$$\",\n\
         superuser: \"DO $$BEGIN IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname \
         = current_user) THEN RAISE EXCEPTION 'no superuser'; END IF; END$$\",\n\
         }};\n\
         query(SQL[process.argv[3]], false, null);\n",
        query.replacen(
            from,
            "Buffer.from('user\\0postgres\\0database\\0' + process.argv[2] + '\\0\\0')",
            1
        )
    )
}

/// The agent's repository besides `fixture_repository`'s own files: the
/// probe, the plant, and a `.gitignore` of what setup and the plants
/// write into the workspace, as a project ignores what its setup
/// generates.
fn repository_files() -> Vec<(String, Vec<u8>)> {
    vec![
        (
            ".gitignore".to_owned(),
            b"setup.out\nplant-a.started\n".to_vec(),
        ),
        ("plant.sh".to_owned(), PLANT.as_bytes().to_vec()),
        ("probe.js".to_owned(), probe_js().into_bytes()),
    ]
}

/// The provider of these tests (ADR-098, D2): `open_agent` of the prepared
/// fixture with the adapter's layer and broker and [`EXTRA`], the node
/// image's `Env` plus `[agent] environment` with the job's own copy as the
/// base environment; `close` closes the replica pod. When `collect` is
/// set, its script runs in its container once the pod is open and again
/// before the close.
pub(super) struct ReplicaJobs {
    pods: Rc<Replicas>,
    prepared: PreparedId,
    node_env: Vec<(String, String)>,
    open: Mutex<Vec<(SandboxId, ReplicaPodId)>>,
    /// Every base environment handed over, in order.
    pub(super) given: Mutex<Vec<Vec<(String, String)>>>,
    /// Make `/tmp/boneli` in the first container once the pod is open: a
    /// provider that breaks the contract.
    leave_dir: bool,
    /// A script run by `/bin/sh` in a container once each pod is open
    /// and again before its close, and its outputs, in order.
    collect: Option<(&'static str, &'static str)>,
    pub(super) collected: Mutex<Vec<String>>,
}

impl ReplicaJobs {
    fn exec(&self, id: &SandboxId, container: &str, script: &str) -> Result<String, String> {
        let out = self
            .pods
            .sandbox_port()
            .exec(
                id,
                &Command {
                    container: name(container),
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), script.to_owned()],
                    environment: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
                },
                &Limits {
                    wall_ms: 60_000,
                    output_bytes: 1 << 20,
                },
            )
            .map_err(|e| e.to_string())?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status != ExitStatus::Code(0) {
            return Err(format!("{script}: {:?}: {text}", out.status));
        }
        Ok(text)
    }
}

impl JobPods for ReplicaJobs {
    fn open(
        &self,
        job: JobKind,
        workspace: WorkspaceBytes,
        layers: &[LayerRef],
        egress: Broker,
    ) -> Result<JobPod, String> {
        let pod = timed(&format!("open_agent ({job:?})"), || {
            self.pods.open_agent(
                &self.prepared,
                &workspace,
                vec![egress],
                layers.to_vec(),
                EXTRA,
            )
        })
        .map_err(|e| e.to_string())?;
        let sandbox = self.pods.sandbox(&pod).map_err(|e| e.to_string())?;
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((sandbox.clone(), pod.clone()));
        let run = RunId::new(format!("agent-{}", next()));
        let base_environment = boneli_replica_toml::overlay_environment(
            &self.node_env,
            self.pods
                .agent_environment(&pod, &run)
                .map_err(|e| e.to_string())?,
        );
        self.given
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(base_environment.clone());
        if self.leave_dir {
            self.exec(&sandbox, "app", "mkdir /tmp/boneli")?;
        }
        if let Some((container, script)) = self.collect {
            let text = self.exec(&sandbox, container, script).unwrap_or_else(|e| e);
            self.collected
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(text);
        }
        Ok(JobPod {
            sandbox,
            container: name("app"),
            base_environment,
        })
    }

    fn close(&self, sandbox: &SandboxId) -> Result<(), String> {
        let pod = {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            let at = open
                .iter()
                .position(|(s, _)| s == sandbox)
                .ok_or("not a pod of this provider")?;
            open.remove(at).1
        };
        if let Some((container, script)) = self.collect {
            let text = self.exec(sandbox, container, script).unwrap_or_else(|e| e);
            self.collected
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(text);
        }
        self.pods.close(&pod).map_err(|e| e.to_string())
    }
}

/// One world of these tests: the replica adapter over its own Linux
/// sandbox and store, the fixture prepared once, the binary sealed on the
/// same sandbox as the pod's user, the agent's repository and evidence.
pub(super) struct ReplicaRig {
    pub(super) linux: Arc<LinuxSandbox>,
    pub(super) pods: Rc<Replicas>,
    prepared: PreparedId,
    node_env: Vec<(String, String)>,
    pub(super) binary: BinaryLayer,
    pub(super) git: FixtureGit,
    pub(super) repo: RepoUrl,
    pub(super) evidence: MapEvidence,
    token: OauthToken,
    pub(super) token_text: String,
    _scratch: Scratch,
}

impl ReplicaRig {
    /// The fixture of `config` prepared through the real egress, and
    /// `bytes` sealed as the binary's layer under `pin`.
    pub(super) fn new(tag: &str, config: &str, bytes: Vec<u8>, pin: &Pin) -> ReplicaRig {
        let scratch = Scratch::new(&format!("agent-replica-{tag}"));
        let shim = shim_copy(&scratch);
        let store = image_store(&scratch);
        pull_images(
            &store,
            [("library/node", NODE), ("library/postgres", POSTGRES)],
        );
        let linux = linux_sandbox(&scratch, &store, shim);
        let pods = Rc::new(
            ReplicaPods::new(parts(Arc::clone(&linux), &linux, &store)).expect("the parts"),
        );
        let config = operator(config);
        let allow = pods.egress(&config).expect("the egress allowlist");
        let egress = Egress::start(
            &named_binary(EGRESS_VAR, EGRESS_BUILD),
            &scratch,
            &format!("agent-replica-{tag}"),
            &allow,
        );
        let base = crate::replica::workspace_of_dir(&crate::replica::fixture_dir());
        let prepared = timed("prepare (npm ci through the egress, seal)", || {
            pods.prepare(&config, &base, Some(egress.broker())).result
        })
        .unwrap_or_else(|e| panic!("prepare: {e}"));
        drop(egress);
        let node = store
            .pull(&ImageRef {
                name: "library/node".to_owned(),
                digest: NODE.to_owned(),
                platform: platform().to_owned(),
                origin: ImageOrigin::Operator,
            })
            .expect("node again, warm");
        let node_env = environment(&store, &node.rootfs);
        let binary = timed("seal the binary", || {
            prepare_binary(
                &*linux,
                &BinarySpec {
                    rootfs: node.rootfs.clone(),
                    user: USER,
                },
                bytes,
                pin,
            )
        })
        .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
        let files = repository_files();
        let borrowed: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let (git, repo) = fixture_repository(&scratch, &borrowed);
        let (token, token_text) = synthetic_token();
        ReplicaRig {
            linux,
            pods,
            prepared,
            node_env,
            binary,
            git,
            repo,
            evidence: MapEvidence::default(),
            token,
            token_text,
            _scratch: scratch,
        }
    }

    /// The fixture with [`SETUP_WRITES`] and the fake `claude`.
    pub(super) fn fake(tag: &str, setup: &str, data: &str) -> ReplicaRig {
        let bytes = FAKE.as_bytes().to_vec();
        let pin = test_pin(&bytes);
        ReplicaRig::new(tag, &fixture_with(setup, data), bytes, &pin)
    }

    /// A provider of this rig's pods.
    pub(super) fn provider(
        &self,
        leave_dir: bool,
        collect: Option<(&'static str, &'static str)>,
    ) -> Rc<ReplicaJobs> {
        Rc::new(ReplicaJobs {
            pods: Rc::clone(&self.pods),
            prepared: self.prepared.clone(),
            node_env: self.node_env.clone(),
            open: Mutex::new(Vec::new()),
            given: Mutex::new(Vec::new()),
            leave_dir,
            collect,
            collected: Mutex::new(Vec::new()),
        })
    }

    /// The adapter's configuration with `provider`'s pods and the broker
    /// `egress` on `socket`.
    pub(super) fn config(
        &self,
        provider: &Rc<ReplicaJobs>,
        socket: &str,
        playbooks: Playbooks,
    ) -> ClaudeCodeConfig {
        let limits = Limits {
            wall_ms: WALL_MS,
            output_bytes: 1 << 20,
        };
        ClaudeCodeConfig {
            repo: self.repo.clone(),
            access: Access::Subscription(self.token.clone()),
            playbooks,
            pods: Pods::Provided(Rc::clone(provider) as Rc<dyn JobPods>),
            binary: self.binary.clone(),
            egress_socket: socket.to_owned(),
            proxy_port: DEFAULT_PROXY_PORT,
            shim_path: SHIM_PATH.to_owned(),
            model: "haiku".to_owned(),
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

    /// The fix request of these tests, the ticket's title the fake's mode.
    pub(super) fn fix(&self, mode: &str) -> FixRequest {
        FixRequest {
            ticket: ticket(mode),
            base: self.git.base.clone(),
            test: b"test".to_vec(),
            analysis: b"The notes lack a line.".to_vec(),
        }
    }

    /// The stored transcript of `record`, as text.
    pub(super) fn transcript(&self, record: &JobRecord) -> String {
        let reference = record.transcript.as_ref().expect("a stored transcript");
        String::from_utf8(self.evidence.get(reference).expect("stored")).expect("UTF-8")
    }

    /// The paths a diff from the base changes, read back from the
    /// repository after it is applied.
    pub(super) fn read_after(&self, diff: &[u8], path: &str) -> Option<Vec<u8>> {
        let base = self
            .git
            .fetch_base(&self.repo, &self.git.base)
            .expect("base");
        let after = self.git.inner.apply(&base, diff).expect("apply");
        self.git
            .read(&after, &RelativePath::parse(path).expect("path"))
            .expect("read")
    }
}

impl Drop for ReplicaRig {
    fn drop(&mut self) {
        let _ = self.pods.release(&self.prepared);
        let _ = self.linux.release(&self.binary.layer);
    }
}

/// The base64 field `key` of `line`, decoded.
fn decoded(line: &boneli_json::Value, key: &str) -> String {
    String::from_utf8(base64_decode(field(line, key))).expect("UTF-8")
}

/// The fix job in a replica pod: the run's copy, the seed, the
/// superuser, setup's output in the workspace, empty scratch, the pod's
/// user, and a diff of the job's own change only.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn in_replica_pod() {
    let rig = ReplicaRig::fake("in", SETUP_WRITES, "");
    let provider = rig.provider(false, None);
    let socket = StubBroker::new(&rig._scratch);
    let config = rig.config(&provider, &socket.path, placeholder_playbooks());
    let agent = ClaudeCodeAgent::new(config, &rig.git, &*rig.linux, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let written = agent
        .write_fix(&rig.fix("replica"))
        .unwrap_or_else(|f| panic!("write_fix: {}", f.detail()));
    let record = &agent.records()[0];
    let transcript = rig.transcript(record);
    let seen = lines_of(&transcript, "boneli_test_replica");
    assert_eq!(seen.len(), 1, "{transcript}");
    let seen = &seen[0];
    let given = provider
        .given
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(given.len(), 1);
    let url = given[0]
        .iter()
        .find(|(n, _)| n == "DATABASE_URL")
        .map(|(_, v)| v.clone())
        .expect("the run's DATABASE_URL");
    println!(
        "agent in a replica pod: url {url:?}; seeded {:?}; superuser {:?}; /tmp {:?}; /dev/shm {:?}; \
         setup {:?}; uid {:?}",
        field(seen, "seeded"),
        field(seen, "superuser"),
        field(seen, "tmp"),
        field(seen, "shm"),
        field(seen, "setup"),
        field(seen, "uid"),
    );
    assert!(
        url.starts_with("postgresql://postgres@127.0.0.1:5432/replica_"),
        "{url}"
    );
    assert_eq!(decoded(seen, "url"), url);
    // node's image sets PATH too; the [agent] value replaced it, once.
    assert!(
        rig.node_env
            .iter()
            .any(|(n, v)| n == "PATH" && v != AGENT_PATH),
        "{:?}",
        rig.node_env
    );
    let paths: Vec<&str> = given[0]
        .iter()
        .filter(|(n, _)| n == "PATH")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(paths, [AGENT_PATH]);
    assert_eq!(field(seen, "path"), AGENT_PATH);
    assert_eq!(field(seen, "seeded"), "ok");
    assert_eq!(field(seen, "superuser"), "ok");
    assert_eq!(field(seen, "setup"), "set-up");
    assert_eq!(field(seen, "uid"), USER.to_string());
    // Only the writers' directory in `/tmp`: setup's leftovers are gone.
    assert_eq!(field(seen, "tmp"), "boneli");
    assert_eq!(field(seen, "shm"), "");
    // The diff: the job's own line, nothing of the layers, nothing the
    // repository ignores, the test as it was.
    assert_eq!(
        rig.read_after(&written.content, "notes.txt").as_deref(),
        Some(&b"one\nchecked\n"[..])
    );
    for absent in [
        "setup.out",
        "node_modules/ms/package.json",
        ".boneli-claude-code/claude",
    ] {
        assert_eq!(rig.read_after(&written.content, absent), None, "{absent}");
    }
    assert_eq!(
        rig.read_after(&written.content, "tests/repro.test")
            .as_deref(),
        Some(&b"assert notes\n"[..])
    );
    assert!(!transcript.contains(&rig.token_text));
    assert!(
        provider
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
}

/// The provider's contract in a real pod (ADR-098, D2): no plant of the
/// open reaches the writers' directory, though plant (b) runs all along
/// and the same plant run by the job does; a provider that leaves
/// `/tmp/boneli` fails the job at its first writer.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn no_process_reaches_the_writers() {
    let rig = ReplicaRig::fake("noreach", SETUP_PLANT, &data_plant());
    let provider = rig.provider(
        false,
        Some(("db", "cat /tmp/plant-b.count /tmp/plant-b.pids; ls /tmp")),
    );
    let socket = StubBroker::new(&rig._scratch);
    let config = rig.config(&provider, &socket.path, placeholder_playbooks());
    let agent = ClaudeCodeAgent::new(config, &rig.git, &*rig.linux, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let written = agent
        .write_fix(&rig.fix("noreach"))
        .unwrap_or_else(|f| panic!("write_fix: {}", f.detail()));
    let transcript = rig.transcript(&agent.records()[0]);
    let seen = lines_of(&transcript, "boneli_test_noreach");
    assert_eq!(seen.len(), 1, "{transcript}");
    let seen = &seen[0];
    let collected = provider
        .collected
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    println!(
        "no process reaches the writers: /tmp/boneli {:?}; /tmp {:?}; plant (a) ran {:?} rounds \
         in setup; control {:?}; the database container at open and at close: {:?}",
        field(seen, "boneli"),
        field(seen, "tmp"),
        field(seen, "started"),
        field(seen, "control"),
        collected,
    );
    // Plant (a) ran in setup, and nothing of it is left.
    assert!(
        field(seen, "started").parse::<u32>().is_ok_and(|n| n >= 1),
        "plant (a) never ran"
    );
    assert_eq!(field(seen, "tmp"), "boneli");
    // Neither plant reached the writers' directory.
    let names: Vec<&str> = field(seen, "boneli").split(',').collect();
    assert!(
        !names.iter().any(|n| n.starts_with("planted-")),
        "{names:?}"
    );
    // Plant (b) outlived the open and ran through the job until the
    // close: its count grew between the two reads (no wall-clock bound,
    // so a loaded runner cannot fail it).
    assert_eq!(collected.len(), 2, "{collected:?}");
    let rounds = |text: &str| -> u32 {
        text.lines()
            .next()
            .and_then(|l| l.trim().parse().ok())
            .unwrap_or(0)
    };
    let (at_open, at_close) = (rounds(&collected[0]), rounds(&collected[1]));
    assert!(
        at_open >= 1 && at_close > at_open,
        "plant (b) ran {at_open} rounds by the open and {at_close} by the close: {collected:?}"
    );
    // The control: the plant reaches the directory from inside the job.
    assert!(
        field(seen, "control").split(',').any(|n| n == "planted-c"),
        "{}",
        field(seen, "control")
    );
    assert_eq!(
        rig.read_after(&written.content, "notes.txt").as_deref(),
        Some(&b"one\nchecked\n"[..])
    );
    assert_eq!(rig.read_after(&written.content, "plant-a.started"), None);

    // A provider that leaves `/tmp/boneli`: the first writer refuses it,
    // the job fails before claude at cost 0, and the pod is closed.
    let breaking = rig.provider(true, None);
    let config = rig.config(&breaking, &socket.path, placeholder_playbooks());
    let agent = ClaudeCodeAgent::new(config, &rig.git, &*rig.linux, &rig.evidence)
        .unwrap_or_else(|e| panic!("agent: {e}"));
    let failure = agent
        .write_fix(&rig.fix("noreach"))
        .expect_err("a left directory fails the job");
    println!(
        "no process reaches the writers: left /tmp/boneli: {}",
        failure.detail()
    );
    assert!(
        failure
            .detail()
            .starts_with("writing /tmp/boneli/request.json failed: exit status 1"),
        "{}",
        failure.detail()
    );
    assert_eq!(failure.cost_micro_usd(), 0);
    assert!(agent.records().is_empty());
    assert!(
        breaking
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
}

/// The replica format's copies of what the agent's adapter owns (the
/// names and prefixes `[agent] environment` refuses, the folder no scratch
/// folder may lie in; ADR-098 D4) are the adapter's own: a test with no
/// host, run by every `cargo test`.
#[test]
fn agent_owned_names_match_the_adapter() {
    let adapter = boneli_agent_claude_code::owned_environment_names();
    let format: Vec<String> = boneli_replica_toml::config::AGENT_OWNED_NAMES
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
    assert_eq!(format, adapter);
    assert_eq!(
        boneli_replica_toml::config::AGENT_OWNED_PREFIXES[..],
        boneli_agent_claude_code::OWNED_ENVIRONMENT_PREFIXES[..]
    );
    // The folder no scratch folder may lie in holds every file of the
    // adapter's own in the pod.
    let dir = boneli_replica_toml::config::AGENT_FILES_DIR;
    assert_eq!(
        boneli_agent_claude_code::REQUEST_PATH
            .rsplit_once('/')
            .map(|(d, _)| d),
        Some(dir)
    );
    for path in [
        boneli_agent_claude_code::WORKLOAD_ENV_PATH,
        boneli_agent_claude_code::COMMANDS_HOME,
    ] {
        assert!(path.starts_with(&format!("{dir}/")), "{path}");
    }
}
