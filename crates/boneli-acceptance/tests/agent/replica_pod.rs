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
//!   claude. The readers of the plants' round counts poll until they
//!   read a round and record exactly that read ([`round_wait`]), so a
//!   read that lands while a plant rewrites its count is never recorded.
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

/// The sleeps of 50 ms a reader of a plant's count takes at most before
/// it records `timeout` ([`round_wait`]): 1,000 × 50 ms = 50,000 ms of
/// sleep inside the 60,000 ms `wall_ms` of plant (a)'s setup step and of
/// the provider's exec, which leaves 10,000 ms, 10 ms per poll, for the
/// polls' own `sleep` and `cat`. A reader slower than that hits the wall
/// instead, which fails the open, never passes the test.
const PLANT_POLLS: u32 = 1_000;

/// A POSIX sh fragment that leaves in `n` the first non-empty read of the
/// file `count`, or `timeout`: it reads at most `polls + 1` times with
/// `polls` sleeps of 50 ms between them, so a round present at the read
/// after the last sleep counts. A plant rewrites its count in place every
/// round (open with `O_TRUNC`, then write), so a read can land between the
/// two and find the file empty; such a read is never recorded, the
/// fragment reads again (#373). `count` goes in single quotes; the
/// fragment holds no `"`, `\`, `{`, `}` or `/proc`, so it embeds unchanged
/// in a TOML basic string, in the replica format's templates (where a
/// brace opens a placeholder) and in the provider's script, and no plant
/// text reaches it.
fn round_wait(count: &str, polls: u32) -> String {
    assert!(
        !count.contains('\''),
        "a quote in the count's path: {count}"
    );
    let fragment = format!(
        "i=0; n=; while :; do if [ -s '{count}' ]; then n=$(cat '{count}'); fi; \
         case $n in ?*) break ;; esac; if [ $i -ge {polls} ]; then n=timeout; break; fi; \
         sleep 0.05; i=$((i + 1)); done"
    );
    assert!(
        !fragment.contains(['"', '\\', '{', '}']) && !fragment.contains("/proc"),
        "{fragment}"
    );
    fragment
}

/// Plant (a)'s setup script: it starts `plant.sh` detached, waits for a
/// round it reads ([`round_wait`]) and writes that read, or `timeout`,
/// into the workspace. The step exits 0 on `timeout`, so the job runs and
/// the test's assertion names the timeout ([`plant_a_rounds`]).
fn setup_plant_script() -> String {
    format!(
        "(/bin/sh /workspace/plant.sh a 2400 </dev/null >/dev/null 2>&1 &) ; {}; \
         echo $n >/workspace/plant-a.started",
        round_wait("/tmp/plant-a.count", PLANT_POLLS)
    )
}

/// Plant (a): a setup step that runs [`setup_plant_script`].
fn setup_plant() -> String {
    format!(
        "[[setup.step]]\ncontainer = \"app\"\nrun = [\"/bin/sh\", \"-c\", \"{}\"]\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n",
        setup_plant_script()
    )
}

/// The script the provider runs in the database container once the pod is
/// open and again before its close: plant (b)'s count as read by
/// [`round_wait`] on `<tmp>/plant-b.count` (or `timeout`) on the first
/// line, never a read of the file taken while the plant rewrote it, then
/// the plant's process count and the listing of `tmp`.
fn plant_b_collect(tmp: &str) -> String {
    format!(
        "{}; echo $n; cat '{tmp}/plant-b.pids'; ls '{tmp}'",
        round_wait(&format!("{tmp}/plant-b.count"), PLANT_POLLS)
    )
}

/// Plant (a)'s record in the workspace as a round count: a number of at
/// least 1, else why not.
fn plant_a_rounds(record: &str) -> Result<u32, String> {
    match record {
        "" => Err("plant (a)'s record is missing from the workspace".to_owned()),
        "timeout" => Err(format!(
            "plant (a) never ran: setup read no round in {} reads over {} sleeps of 50 ms",
            thousands(PLANT_POLLS + 1),
            thousands(PLANT_POLLS)
        )),
        _ => record
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| record.parse::<u32>().ok())
            .flatten()
            .filter(|n| *n >= 1)
            .ok_or_else(|| format!("plant (a)'s record is not a round: {record:?}")),
    }
}

/// `n` with a comma between every three digits, as the messages write it.
fn thousands(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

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
    let sql = data_plant_sql();
    assert!(!sql.contains(['"', '\\']), "{sql}");
    let run: Vec<String> = DATA_PLANT_PSQL
        .iter()
        .copied()
        .chain([sql.as_str()])
        .map(|a| format!("\"{a}\""))
        .collect();
    format!(
        "[[data.step]]\ncontainer = \"db\"\nrun = [{}]\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n",
        run.join(", ")
    )
}

/// The psql arguments of plant (b)'s data step before its SQL.
const DATA_PLANT_PSQL: [&str; 8] = [
    "/usr/lib/postgresql/17/bin/psql",
    "-X",
    "-q",
    "-v",
    "ON_ERROR_STOP=1",
    "-d",
    "{seed_url}",
    "-c",
];

/// The SQL of plant (b)'s data step. The server starts the program with
/// `popen` and buffers COPY's row in stdio, so it writes the row only when
/// it closes the pipe; the program drains its input first
/// (`/usr/bin/cat >/dev/null;`), so that write always has a reader. A
/// program that never reads and has exited by then leaves the write
/// without one, and the step fails with `could not close pipe to external
/// command: Broken pipe` (#373).
fn data_plant_sql() -> String {
    format!(
        "COPY (SELECT 1) TO PROGRAM '/usr/bin/cat >/dev/null; echo {} | /usr/bin/base64 -d \
         >/tmp/plant.sh && (/bin/sh /tmp/plant.sh b 2400 </dev/null >/dev/null 2>&1 &)'",
        base64(PLANT.as_bytes())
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
    collect: Option<(&'static str, String)>,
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
        if let Some((container, script)) = &self.collect {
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
        if let Some((container, script)) = &self.collect {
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
        collect: Option<(&'static str, String)>,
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
    let rig = ReplicaRig::fake("noreach", &setup_plant(), &data_plant());
    let provider = rig.provider(false, Some(("db", plant_b_collect("/tmp"))));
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
    if let Err(why) = plant_a_rounds(field(seen, "started")) {
        panic!("{why}");
    }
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

/// `/bin/sh -c script` on the host; its standard output. It must exit 0.
fn host_sh(script: &str) -> String {
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", script])
        .output()
        .expect("run /bin/sh");
    assert!(
        out.status.success(),
        "{script}: {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("UTF-8")
}

/// What [`round_wait`] on `count` leaves in `n`.
fn waited(count: &Path, polls: u32) -> String {
    let script = format!(
        "{}; echo $n",
        round_wait(count.to_str().expect("a UTF-8 path"), polls)
    );
    host_sh(&script).trim_end_matches('\n').to_owned()
}

/// A scratch directory and a folder in it whose name has a space, which
/// the fragments must quote.
fn spaced(tag: &str) -> (Scratch, PathBuf) {
    let scratch = Scratch::new(tag);
    let dir = scratch.path("with space");
    fs::create_dir(&dir).expect("create the folder");
    (scratch, dir)
}

/// Writes `text` to `path` after `ms` on a thread of its own, as a plant
/// writes its count: open with `O_TRUNC`, then write.
fn write_later(path: PathBuf, text: &'static str, ms: u64) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        fs::write(&path, text).expect("write the count");
    })
}

/// Host-less: the fragment records the round it read.
#[test]
fn round_wait_records_the_round_it_read() {
    let (_scratch, dir) = spaced("round-read");
    let count = dir.join("plant-a.count");
    fs::write(&count, "7\n").expect("write");
    assert_eq!(waited(&count, 10), "7");
}

/// Host-less: an empty count, a truncation in flight, is never recorded;
/// the fragment reads again and records the next round.
#[test]
fn round_wait_skips_an_empty_read() {
    let (_scratch, dir) = spaced("round-empty");
    let count = dir.join("plant-a.count");
    fs::write(&count, "").expect("write");
    let writer = write_later(count.clone(), "4\n", 200);
    assert_eq!(waited(&count, 100), "4");
    writer.join().expect("the writer");
}

/// Host-less: a count not there yet (a plant that has not started) is
/// waited for.
#[test]
fn round_wait_waits_for_a_missing_file() {
    let (_scratch, dir) = spaced("round-missing");
    let count = dir.join("plant-b.count");
    let writer = write_later(count.clone(), "5\n", 200);
    assert_eq!(waited(&count, 100), "5");
    writer.join().expect("the writer");
}

/// Host-less: no round within the bound, missing or empty, is `timeout`.
#[test]
fn round_wait_times_out_without_a_round() {
    let (_scratch, dir) = spaced("round-timeout");
    let count = dir.join("plant-a.count");
    assert_eq!(waited(&count, 2), "timeout");
    fs::write(&count, "").expect("write");
    assert_eq!(waited(&count, 2), "timeout");
}

/// Host-less: reads are polls + 1, so with no sleep at all the one read
/// still counts.
#[test]
fn round_wait_reads_after_its_last_sleep() {
    let (_scratch, dir) = spaced("round-last");
    let count = dir.join("plant-a.count");
    assert_eq!(waited(&count, 0), "timeout");
    fs::write(&count, "3\n").expect("write");
    assert_eq!(waited(&count, 0), "3");
}

/// Host-less: a path the single quotes cannot hold is refused.
#[test]
#[should_panic(expected = "a quote in the count's path")]
fn round_wait_refuses_a_quote_in_its_path() {
    round_wait("/tmp/it's/plant-a.count", 1);
}

/// Host-less: a fragment that would not embed unchanged in a TOML basic
/// string, or that names `/proc`, is refused.
#[test]
fn round_wait_refuses_what_it_cannot_embed() {
    for count in [
        "/tmp/a\"b",
        "/tmp/a\\b",
        "/tmp/a{b",
        "/tmp/a}b",
        "/proc/1/root/tmp/plant-a.count",
    ] {
        let refused = std::panic::catch_unwind(|| round_wait(count, 1));
        assert!(refused.is_err(), "{count}");
    }
}

/// Host-less: the collect script's first line is the count it read, never
/// the pids value behind a count read while the plant rewrote it.
#[test]
fn collect_prints_the_read_count_first() {
    let (_scratch, dir) = spaced("collect");
    let count = dir.join("plant-b.count");
    fs::write(&count, "").expect("write");
    fs::write(dir.join("plant-b.pids"), "9\n").expect("write");
    let writer = write_later(count, "6\n", 200);
    let out = host_sh(&plant_b_collect(dir.to_str().expect("a UTF-8 path")));
    writer.join().expect("the writer");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, ["6", "9", "plant-b.count", "plant-b.pids"], "{out}");
}

/// Host-less: plant (a)'s record, read.
#[test]
fn plant_a_rounds_table() {
    let never =
        "plant (a) never ran: setup read no round in 1,001 reads over 1,000 sleeps of 50 ms";
    let rows: [(&str, Result<u32, &str>); 10] = [
        ("1", Ok(1)),
        ("2400", Ok(2400)),
        ("timeout", Err(never)),
        ("", Err("plant (a)'s record is missing from the workspace")),
        ("0", Err("plant (a)'s record is not a round: \"0\"")),
        ("x", Err("plant (a)'s record is not a round: \"x\"")),
        (" 3", Err("plant (a)'s record is not a round: \" 3\"")),
        ("+3", Err("plant (a)'s record is not a round: \"+3\"")),
        ("3\n", Err("plant (a)'s record is not a round: \"3\\n\"")),
        (
            "4294967296",
            Err("plant (a)'s record is not a round: \"4294967296\""),
        ),
    ];
    for (record, expected) in rows {
        assert_eq!(
            plant_a_rounds(record),
            expected.map_err(str::to_owned),
            "{record:?}"
        );
    }
}

/// Host-less: the setup and data steps of the plants come out of the
/// fixture's TOML as the scripts they were built from.
#[test]
fn plant_steps_round_trip_through_toml() {
    let text = fixture_with(&setup_plant(), &data_plant());
    // The replica format's own loader takes them too: it reads a brace in
    // a step's argument as a placeholder and refuses one it does not know.
    if let Err(e) = boneli_replica_toml::load(
        &operator(&text),
        &boneli_replica_toml::LoadPolicy::default(),
    ) {
        panic!("the replica format refuses the plants' steps: {e:?}");
    }
    let limits = boneli_toml::Limits::new(1 << 20, 16).expect("limits");
    let table = boneli_toml::parse(text.as_bytes(), &limits).expect("the fixture parses");
    let last_step = |section: &str| -> boneli_toml::Table {
        table
            .get(section)
            .and_then(boneli_toml::Value::as_table)
            .and_then(|t| t.get("step"))
            .and_then(boneli_toml::Value::as_array)
            .and_then(<[boneli_toml::Value]>::last)
            .and_then(boneli_toml::Value::as_table)
            .unwrap_or_else(|| panic!("no {section}.step"))
            .clone()
    };
    let run = |step: &boneli_toml::Table| -> Vec<String> {
        step.get("run")
            .and_then(boneli_toml::Value::as_array)
            .expect("run")
            .iter()
            .map(|v| v.as_str().expect("a string").to_owned())
            .collect()
    };
    let setup = last_step("setup");
    assert_eq!(
        setup.get("container").and_then(boneli_toml::Value::as_str),
        Some("app")
    );
    assert_eq!(
        run(&setup),
        ["/bin/sh".to_owned(), "-c".to_owned(), setup_plant_script()]
    );
    let data = last_step("data");
    assert_eq!(
        data.get("container").and_then(boneli_toml::Value::as_str),
        Some("db")
    );
    let mut psql: Vec<String> = DATA_PLANT_PSQL.iter().map(|a| (*a).to_owned()).collect();
    psql.push(data_plant_sql());
    assert_eq!(run(&data), psql);
}

/// Host-less: plant (b)'s COPY program drains its input before anything
/// else, and still writes [`PLANT`].
#[test]
fn data_plant_program_drains_its_input() {
    let sql = data_plant_sql();
    let program = sql
        .strip_prefix("COPY (SELECT 1) TO PROGRAM '")
        .and_then(|p| p.strip_suffix('\''))
        .unwrap_or_else(|| panic!("{sql}"));
    assert!(!program.contains('\''), "{program}");
    let rest = program
        .strip_prefix("/usr/bin/cat >/dev/null; echo ")
        .unwrap_or_else(|| panic!("{program}"));
    let (encoded, rest) = rest.split_once(' ').expect("the plant's base64");
    assert_eq!(base64_decode(encoded), PLANT.as_bytes());
    assert_eq!(
        rest,
        "| /usr/bin/base64 -d >/tmp/plant.sh && (/bin/sh /tmp/plant.sh b 2400 </dev/null \
         >/dev/null 2>&1 &)"
    );
}
