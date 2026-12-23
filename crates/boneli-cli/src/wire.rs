//! The real adapters of `boneli run` (ADR-106, D1 and D2): what the run's
//! files give, checked before anything is made, then the run of
//! [`crate::run`] on the adapters this program wires.
//!
//! - One `FsStore` per process holds the summary, the egress logs and the
//!   transcripts, so each reference the summary names resolves in the store
//!   that holds it (ADR-069, D3).
//! - The git adapter's root is `git-<run>` in this process's directory,
//!   removed when the run ends, however it ends.
//! - The replica adapter's data adapters are one `PostgresData` per pod,
//!   with no registered dump (ADR-056: the format has no source that names
//!   one, so its per-instance bound holds at 0).
//! - Operator artifacts are fetched by the runner over the program's dial,
//!   pinned by size and SHA-256 (ADR-070), so no pod and no prepare
//!   allowlist reaches their host.
//! - The loader's policy is `LoadPolicy::default()`, which admits an
//!   operator's configuration only.
//! - The Claude Code adapter is built for each run, with the replica's
//!   `[repository] url` as its repository.
//!
//! [`onboard`] wires `boneli onboard` the same way, plus the production
//! tally and the onboarding policy (ADR-112).

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use boneli_agent_claude_code::{
    Access, BinarySpec, ClaudeCodeAgent, ClaudeCodeConfig, MAX_TOKEN_BYTES, MIN_TOKEN_BYTES,
    OauthToken, Pin, Playbooks, Pods, prepare_binary,
};
use boneli_app::{
    Agent, ContainerName, Evidence, Git, ImageRef, ImageStore, Limits, ReplicaConfig, RepoUrl,
    RootfsRef, Sandbox,
};
use boneli_data_postgres::{PostgresConfig, PostgresData};
use boneli_domain::{CommitSha, Ticket};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_oci::OciImageStore;
use boneli_private_dir::secret::read_secret_file;
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::{AgentExtra, ArtifactFetch, DataAdapter, DataPlan, LoadPolicy, Parts};
use boneli_sandbox_linux::{LayerDisk, SHIM_PATH};
use boneli_store_fs::FsStore;

use crate::config::{self, ClaudeCode, Config};
use crate::egress::{self, Sessions};
use crate::ids::RandomIds;
use crate::images::ImageDial;
use crate::log::{self, Level, Log};
use crate::pods::{AgentPods, Replicas};
use crate::run::{self, AgentJob, AgentRun, Agents, Plan, Ports, ProbeSpec, RunHost};
use crate::sandbox::{ADAPTERS, Adapter, DiskCell, disk_now};
use crate::startup::{self, Runtime};
use crate::{EXIT_CONFIG, EXIT_FAILED, EXIT_OK, playbooks, ticket};

/// The git program: the git adapter never searches `PATH` (ADR-010).
pub const GIT_BINARY: &str = "/usr/bin/git";

/// The prefix of every database the run's data adapters make.
pub const DATA_PREFIX: &str = "boneli";

/// The agent's share of its pod beyond `[limits.run]`: claude, its shim
/// and their tasks (ADR-106, D6): T11's largest job pod `memory.peak` over
/// four `oci-acceptance` runs, 198,483,968 bytes, × 1.5 rounded up to
/// 64 MiB, and 2 × its largest `pids.peak`, 34.
pub const AGENT_EXTRA: AgentExtra = AgentExtra {
    memory_bytes: 335_544_320,
    processes: 68,
};

/// Each command of a data adapter: the limits of the acceptance tests'
/// adapters, which load the shipped replicas' seeds (ADR-048).
const DATA_LIMITS: Limits = Limits {
    wall_ms: 120_000,
    output_bytes: 1 << 20,
};

/// The largest replica configuration this program reads: the format's own
/// bound.
const MAX_REPLICA_BYTES: usize = boneli_replica_toml::config::MAX_CONFIG_BYTES;

/// The three files of a run.
#[derive(Clone, Debug)]
pub struct Files<'a> {
    /// `--config`.
    pub config: &'a Path,
    /// `--replica`.
    pub replica: &'a Path,
    /// `--ticket`.
    pub ticket: &'a Path,
}

/// A view of the git port: one a test wraps around it.
pub type GitView = Box<dyn for<'a> Fn(&'a dyn Git) -> Box<dyn Git + 'a>>;
/// A view of the sandbox port: one a test wraps around it.
pub type SandboxView = Box<dyn for<'a> Fn(&'a dyn Sandbox) -> Box<dyn Sandbox + 'a>>;
/// A view of the egress sessions: one a test wraps around them.
pub type SessionsView = Box<dyn for<'a> Fn(&'a dyn Sessions) -> Box<dyn Sessions + 'a>>;

/// What a host test may change of the wiring; [`Seams::production`]
/// changes nothing. Nothing but this crate's own tests can reach them:
/// nothing depends on a composition root.
pub struct Seams {
    /// The Claude Code pin the binary is checked against.
    pub pin: Pin,
    /// The URL forms the git adapter accepts.
    pub transports: Transports,
    /// The git program.
    pub git: PathBuf,
    /// The git port the run and the agent see.
    pub git_view: Option<GitView>,
    /// The sandbox port the probe and the agent see.
    pub sandbox_view: Option<SandboxView>,
    /// The egress sessions the run sees.
    pub sessions_view: Option<SessionsView>,
    /// The agent's share of its pod.
    pub extra: AgentExtra,
    /// Where the image store's connections go in place of its registries.
    pub images_dial: Option<ImageDial>,
}

impl Seams {
    /// The wiring of the program: the pin of this host's platform.
    pub fn production() -> Result<Seams, String> {
        Ok(Seams {
            pin: host_pin()?,
            transports: Transports::Https,
            git: PathBuf::from(GIT_BINARY),
            git_view: None,
            sandbox_view: None,
            sessions_view: None,
            extra: AGENT_EXTRA,
            images_dial: None,
        })
    }
}

/// The pin of the Claude Code build for this host.
pub fn host_pin() -> Result<Pin, String> {
    let platform = match std::env::consts::ARCH {
        "x86_64" => "linux-x64",
        "aarch64" => "linux-arm64",
        other => return Err(format!("no Claude Code build is pinned for {other}")),
    };
    Pin::for_platform(platform).ok_or_else(|| format!("no Claude Code pin for {platform}"))
}

/// The image platform of this host, as the replica adapter takes it.
pub fn host_platform() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("linux/amd64"),
        "aarch64" => Ok("linux/arm64"),
        other => Err(format!("no replica image platform for {other}")),
    }
}

/// Runs `boneli run` and gives its exit code.
pub fn command(files: &Files<'_>, out: &mut dyn Write, log: &Log) -> u8 {
    match Seams::production() {
        Ok(seams) => with(files, ADAPTERS, seams, out, log),
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            EXIT_CONFIG
        }
    }
}

/// What the run's files give, every rule checked.
pub struct Inputs {
    /// The configuration.
    pub config: Config,
    /// Its `[agent.claude_code]`.
    pub claude: ClaudeCode,
    /// The four playbooks.
    pub playbooks: Playbooks,
    /// The ticket.
    pub ticket: Ticket,
    /// The replica's configuration, as written.
    pub replica: ReplicaConfig,
    /// The replica's `[repository]`.
    pub repo: RepoUrl,
    /// Its commit.
    pub commit: CommitSha,
    /// The first container: its name and the reference of its image.
    pub first: (ContainerName, ImageRef),
    /// The credential.
    pub access: Access,
}

/// One problem of a file, logged as `<event>` with the file.
#[derive(Debug)]
pub struct Refused {
    /// The log event.
    pub event: &'static str,
    /// The file or directory.
    pub file: PathBuf,
    /// Every problem, at least one.
    pub problems: Vec<String>,
}

pub(crate) fn refused(event: &'static str, file: &Path, problems: Vec<String>) -> Refused {
    Refused {
        event,
        file: file.to_path_buf(),
        problems,
    }
}

/// Reads and checks every file of a run before anything is made.
pub fn inputs(files: &Files<'_>, platform: &str) -> Result<Inputs, Refused> {
    let config = config::load(files.config)
        .map_err(|e| refused("config.error", files.config, e.problems))?;
    let claude = config.claude_code.clone().ok_or_else(|| {
        refused(
            "config.error",
            files.config,
            vec![String::from(
                "agent.claude_code is missing: run and debug need the agent's keys",
            )],
        )
    })?;
    let playbooks = playbooks::load(&claude.playbooks)
        .map_err(|e| refused("playbooks.error", &claude.playbooks, e.problems))?
        .agent;
    let ticket =
        ticket::load(files.ticket).map_err(|e| refused("ticket.error", files.ticket, e))?;
    let (replica, repo, commit, first) = replica_inputs(files.replica, platform)?;
    let access = access(&claude)?;
    Ok(Inputs {
        config,
        claude,
        playbooks,
        ticket,
        replica,
        repo,
        commit,
        first,
        access,
    })
}

/// The credential `[agent.claude_code] token_file` holds.
pub fn access(claude: &ClaudeCode) -> Result<Access, Refused> {
    let token = read_secret_file(&claude.token_file, MIN_TOKEN_BYTES, MAX_TOKEN_BYTES)
        .map_err(|e| e.to_string())
        .and_then(|secret| {
            String::from_utf8(secret.take()).map_err(|_| String::from("it is not UTF-8"))
        })
        .and_then(|text| OauthToken::new(text).map_err(|e| e.to_string()))
        .map_err(|e| {
            refused(
                "config.error",
                &claude.token_file,
                vec![format!("agent.claude_code.token_file: {e}")],
            )
        })?;
    Ok(Access::Subscription(token))
}

/// The replica's configuration, its repository, commit and first
/// container. The format leaves `[repository]` optional; a run needs it.
pub fn replica_inputs(
    path: &Path,
    platform: &str,
) -> Result<(ReplicaConfig, RepoUrl, CommitSha, (ContainerName, ImageRef)), Refused> {
    let bytes = config::read_operator_file(path, MAX_REPLICA_BYTES)
        .map_err(|e| refused("replica.error", path, vec![e]))?;
    let replica = ReplicaConfig {
        bytes,
        origin: boneli_app::ImageOrigin::Operator,
    };
    let loaded = boneli_replica_toml::load(&replica, &LoadPolicy::default())
        .map_err(|e| refused("replica.error", path, vec![e.to_string()]))?;
    let Some(repository) = loaded.repository.as_ref() else {
        return Err(refused(
            "replica.error",
            path,
            vec![String::from(
                "[repository] is missing: run fetches the replica's repository at its commit",
            )],
        ));
    };
    let commit = CommitSha::parse(&repository.commit)
        .map_err(|e| refused("replica.error", path, vec![format!("{e:?}")]))?;
    let Some(first) = loaded.containers.first() else {
        return Err(refused(
            "replica.error",
            path,
            vec![String::from("it has no container")],
        ));
    };
    let image = ImageRef {
        name: first.image.clone(),
        digest: first.digest.clone(),
        platform: platform.to_owned(),
        origin: loaded.origin,
    };
    Ok((
        replica,
        RepoUrl::new(repository.url.clone()),
        commit,
        (first.name.clone(), image),
    ))
}

/// The git adapter's root of run `run` in the directory `work`.
pub fn git_root(work: &Path, run: &str) -> PathBuf {
    work.join(format!("git-{run}"))
}

/// A run's git root, removed when it drops, however the run ended.
pub struct GitRoot {
    path: PathBuf,
    log: Log,
}

impl GitRoot {
    /// The root at `path`, which the git adapter makes.
    pub fn new(path: PathBuf, log: &Log) -> GitRoot {
        GitRoot {
            path,
            log: log.clone(),
        }
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes it now: a failure is logged and returned.
    pub fn remove(&self) -> Result<(), String> {
        match fs::remove_dir_all(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                let why = format!("removing the git root: {e}");
                let fields = [
                    ("dir", log::path(&self.path)),
                    ("error", why.as_str().into()),
                ];
                self.log.event(Level::Error, "run.cleanup_failed", fields);
                Err(why)
            }
        }
    }
}

impl Drop for GitRoot {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// The data adapter of each pod: one `PostgresData` per plan, with the
/// `Env` of the `[data]` container's image under the configuration's
/// variables, and no registered dump.
pub fn data_factory(
    sandbox: Arc<dyn Sandbox>,
    images: Arc<OciImageStore>,
) -> boneli_replica_toml::DataFactory<PostgresData<dyn Sandbox>> {
    Box::new(move |plan: &DataPlan| {
        // `open` pulled it already: a warm pull, no registry request.
        let pulled = images
            .pull(&plan.image)
            .map_err(|e| format!("the database image: {e}"))?;
        let config = images
            .config(&pulled.rootfs)
            .map_err(|e| format!("the database image's configuration: {e}"))?;
        let environment = data_environment(&config.env, &plan.environment);
        let snapshots = PostgresData::new(
            Arc::clone(&sandbox),
            postgres_config(plan, environment.clone()),
        )
        .map_err(|e| format!("the data adapter: {e}"))?;
        Ok(DataAdapter {
            snapshots,
            shell: String::from("/bin/sh"),
            environment,
            limits: DATA_LIMITS,
        })
    })
}

/// The image's `Env` with the plan's variables over it.
pub fn data_environment(image: &[String], plan: &[(String, String)]) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = image
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .filter(|(k, _)| !plan.iter().any(|(p, _)| p == k))
        .collect();
    env.extend(plan.iter().cloned());
    env
}

/// The data adapter's configuration of `plan`: no registered dump, and no
/// load of one past ADR-056 D8's check.
pub fn postgres_config(plan: &DataPlan, environment: Vec<(String, String)>) -> PostgresConfig {
    PostgresConfig {
        container: plan.container.clone(),
        shell: String::from("/bin/sh"),
        environment,
        maintenance_database: plan.maintenance_database.clone(),
        prefix: plan.prefix.clone(),
        limits: DATA_LIMITS,
        dumps: vec![],
        allow_dump_in_argv: false,
    }
}

/// The host's side of a run: the binary's layer, sealed once on the first
/// container's image, and the sealed layers' disk.
pub(crate) struct CliHost<'a> {
    pub(crate) images: &'a OciImageStore,
    pub(crate) first: &'a ImageRef,
    pub(crate) user: u32,
    pub(crate) binary: &'a Path,
    pub(crate) pin: Pin,
    pub(crate) sealed: Cell<bool>,
    pub(crate) rootfs: RefCell<Option<RootfsRef>>,
    pub(crate) disk: &'a DiskCell,
    pub(crate) git_root: &'a GitRoot,
}

impl CliHost<'_> {
    fn first_rootfs(&self) -> Result<RootfsRef, String> {
        if let Some(rootfs) = self.rootfs.borrow().as_ref() {
            return Ok(rootfs.clone());
        }
        let pulled = self
            .images
            .pull(self.first)
            .map_err(|e| format!("the first container's image: {e}"))?;
        *self.rootfs.borrow_mut() = Some(pulled.rootfs.clone());
        Ok(pulled.rootfs)
    }
}

impl RunHost for CliHost<'_> {
    fn seal_binary(
        &self,
        sandbox: &dyn Sandbox,
    ) -> Result<boneli_agent_claude_code::BinaryLayer, String> {
        let bytes = binary_bytes(&self.sealed, self.binary, &self.pin)?;
        let spec = BinarySpec {
            rootfs: self.first_rootfs()?,
            user: self.user,
        };
        prepare_binary(sandbox, &spec, bytes, &self.pin).map_err(|e| e.to_string())
    }

    fn image_env(&self) -> Result<Vec<(String, String)>, String> {
        let config = self
            .images
            .config(&self.first_rootfs()?)
            .map_err(|e| format!("the first container's image: {e}"))?;
        Ok(data_environment(&config.env, &[]))
    }

    fn disk(&self) -> Option<LayerDisk> {
        disk_now(self.disk)
    }

    fn net_namespace(&self) -> Result<String, String> {
        let link = fs::read_link("/proc/self/ns/net")
            .map_err(|e| format!("the runner's network namespace: {e}"))?;
        link.into_os_string()
            .into_string()
            .map_err(|_| String::from("the runner's network namespace: not UTF-8"))
    }

    fn end(&self) -> Result<(), String> {
        self.git_root.remove()
    }
}

/// The bytes of the binary at `path`, checked against `pin` before any
/// pull, so a file that breaks it reaches no pod; once per process, by
/// `sealed`.
pub fn binary_bytes(sealed: &Cell<bool>, path: &Path, pin: &Pin) -> Result<Vec<u8>, String> {
    if sealed.replace(true) {
        return Err(String::from(
            "the binary's layer is sealed once per process",
        ));
    }
    let size = usize::try_from(pin.size).unwrap_or(usize::MAX);
    let bytes = config::read_operator_file(path, size)
        .map_err(|e| format!("agent.claude_code.binary: {e}"))?;
    pin.check(&bytes)
        .map_err(|e| format!("agent.claude_code.binary: {e}"))?;
    Ok(bytes)
}

/// The Claude Code adapter of a run.
struct ClaudeAgents<'a> {
    git: &'a dyn Git,
    sandbox: &'a dyn Sandbox,
    evidence: &'a dyn Evidence,
    repo: &'a RepoUrl,
    access: &'a Access,
    playbooks: &'a Playbooks,
    claude: &'a ClaudeCode,
}

/// The Claude Code adapter's configuration for `job`: the replica's
/// repository, the credential, the playbooks and every key of
/// `[agent.claude_code]` the adapter takes, unchanged; the cost cap and the
/// turn bound are what bound a job's charge (ADR-106, Consequences).
pub fn claude_config(
    claude: &ClaudeCode,
    repo: &RepoUrl,
    access: &Access,
    playbooks: &Playbooks,
    job: &AgentJob<'_>,
) -> ClaudeCodeConfig {
    agent_config(
        claude,
        repo,
        access,
        playbooks,
        Rc::clone(&job.pods),
        job.binary,
        job.egress_socket,
    )
}

/// [`claude_config`] from its parts, as `boneli debug` builds each job's
/// agent (ADR-114, D2).
pub fn agent_config(
    claude: &ClaudeCode,
    repo: &RepoUrl,
    access: &Access,
    playbooks: &Playbooks,
    pods: Rc<dyn boneli_agent_claude_code::JobPods>,
    binary: &boneli_agent_claude_code::BinaryLayer,
    egress_socket: &str,
) -> ClaudeCodeConfig {
    ClaudeCodeConfig {
        repo: repo.clone(),
        access: access.clone(),
        playbooks: playbooks.clone(),
        pods: Pods::Provided(pods),
        binary: binary.clone(),
        egress_socket: egress_socket.to_owned(),
        proxy_port: claude.proxy_port,
        shim_path: SHIM_PATH.to_owned(),
        model: claude.model.clone(),
        one_model: false,
        max_turns: claude.max_turns,
        job_limits: claude.limits,
        max_job_cost_micro_usd: claude.max_job_cost_micro_usd,
    }
}

impl Agents for ClaudeAgents<'_> {
    fn triage(&self, job: AgentJob<'_>) -> AgentRun {
        let config = claude_config(self.claude, self.repo, self.access, self.playbooks, &job);
        let agent = match ClaudeCodeAgent::new(config, self.git, self.sandbox, self.evidence) {
            Ok(agent) => agent,
            Err(e) => {
                return AgentRun {
                    result: Err(format!("the agent's configuration: {e}")),
                    records: Vec::new(),
                };
            }
        };
        let result = agent
            .triage(job.request)
            .map_err(|e| format!("{} ({} µUSD)", e.detail(), e.cost_micro_usd()));
        AgentRun {
            result,
            records: agent.records(),
        }
    }
}

/// Runs `boneli run` with the adapters `adapters` and the wiring `seams`.
pub fn with(
    files: &Files<'_>,
    adapters: &[Adapter],
    mut seams: Seams,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let platform = match host_platform() {
        Ok(platform) => platform,
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let inputs = match inputs(files, platform) {
        Ok(inputs) => inputs,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(&e.file)), ("error", problem.into())];
                log.event(Level::Error, e.event, fields);
            }
            return EXIT_CONFIG;
        }
    };
    let runtime = match startup::start_over(&inputs.config, adapters, seams.images_dial.take(), log)
    {
        Ok(runtime) => runtime,
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let store = match FsStore::open(&inputs.config.store_root) {
        Ok(store) => store,
        Err(e) => {
            let why = format!("store.root: {e}");
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let ids = match RandomIds::new() {
        Ok(ids) => Rc::new(ids),
        Err(e) => {
            log.event(Level::Error, "start.failed", [("error", e.into())]);
            return EXIT_CONFIG;
        }
    };
    wired(&inputs, runtime, &store, ids, seams, platform, out, log)
}

#[allow(clippy::too_many_arguments)]
fn wired(
    inputs: &Inputs,
    runtime: Runtime,
    store: &FsStore,
    ids: Rc<RandomIds>,
    seams: Seams,
    platform: &str,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let Runtime {
        sandbox,
        images,
        dial,
        work,
        adapter: _,
        disk,
    } = runtime;
    let sandbox: Arc<dyn Sandbox> = Arc::from(sandbox);
    let run_id = boneli_app::Ids::run_id(&*ids);
    let root = GitRoot::new(git_root(work.path(), run_id.as_str()), log);
    let git_cli = match GitCli::open(GitCliConfig {
        git: seams.git.clone(),
        root: root.path().to_path_buf(),
        transports: seams.transports,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    }) {
        Ok(git) => git,
        Err(e) => {
            let why = format!("the git adapter: {e}");
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_FAILED;
        }
    };
    let pods = Replicas::new(Parts {
        images: Arc::clone(&images),
        sandbox: Arc::clone(&sandbox),
        data: data_factory(Arc::clone(&sandbox), Arc::clone(&images)),
        data_prefix: DATA_PREFIX.to_owned(),
        shim_path: SHIM_PATH.to_owned(),
        platform: platform.to_owned(),
        user: inputs.config.replica_user,
        policy: LoadPolicy::default(),
        artifacts: Some(ArtifactFetch {
            dial: Box::new(dial),
            timeouts: ArtifactTimeouts::default(),
        }),
    });
    let pods: Rc<dyn AgentPods> = match pods {
        Ok(pods) => Rc::new(pods),
        Err(e) => {
            let why = format!("the replica adapter: {e:?}");
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_FAILED;
        }
    };
    let egress = egress::process(&inputs.config.egress, &work);
    let git_view = seams.git_view.as_ref().map(|view| view(&git_cli));
    let git: &dyn Git = git_view.as_deref().unwrap_or(&git_cli);
    let sandbox_view = seams.sandbox_view.as_ref().map(|view| view(&*sandbox));
    let probe_sandbox: &dyn Sandbox = sandbox_view.as_deref().unwrap_or(&*sandbox);
    let sessions_view = seams.sessions_view.as_ref().map(|view| view(&egress));
    let sessions: &dyn Sessions = sessions_view.as_deref().unwrap_or(&egress);
    let host = CliHost {
        images: &images,
        first: &inputs.first.1,
        user: inputs.config.replica_user,
        binary: &inputs.claude.binary,
        pin: seams.pin,
        sealed: Cell::new(false),
        rootfs: RefCell::new(None),
        disk: &disk,
        git_root: &root,
    };
    let agents = ClaudeAgents {
        git,
        sandbox: probe_sandbox,
        evidence: store,
        repo: &inputs.repo,
        access: &inputs.access,
        playbooks: &inputs.playbooks,
        claude: &inputs.claude,
    };
    let plan = Plan {
        run: run_id,
        replica: inputs.replica.clone(),
        repo: inputs.repo.clone(),
        commit: inputs.commit.clone(),
        first: inputs.first.0.clone(),
        ticket: inputs.ticket.clone(),
        probe: ProbeSpec {
            shim_path: SHIM_PATH.to_owned(),
            proxy_port: inputs.claude.proxy_port,
        },
        extra: seams.extra,
    };
    let ports = Ports {
        git,
        pods: Rc::clone(&pods),
        sandbox: probe_sandbox,
        sessions,
        evidence: store,
        host: &host,
        agents: &agents,
        ids: ids as Rc<dyn boneli_app::Ids>,
        log,
    };
    let (summary, stored) = run::run(&ports, &plan);
    let line = run::report(log, &summary, stored.as_ref());
    // A closed standard output is the reader's choice; the exit code says
    // the same.
    let _ = writeln!(out, "{line}");
    // The order things end in: the pods before the sandbox, the sandbox
    // before the images, everything before the directory it wrote below.
    // `agents` holds borrows only.
    drop(ports);
    drop(sessions_view);
    drop(egress);
    drop(host);
    drop(git_view);
    drop(git_cli);
    drop(root);
    drop(sandbox_view);
    drop(pods);
    drop(sandbox);
    drop(images);
    drop(work);
    exit_code(&summary, stored.as_ref())
}

/// The exit code of a run (ADR-106, D1): 0 only when every check held and
/// the summary was stored, so the reference on standard output resolves.
pub fn exit_code(summary: &run::Summary, stored: Option<&boneli_domain::EvidenceRef>) -> u8 {
    if summary.held() && stored.is_some() {
        EXIT_OK
    } else {
        EXIT_FAILED
    }
}

pub mod onboard;

#[cfg(test)]
mod tests;
