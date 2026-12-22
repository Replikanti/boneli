//! The real adapters of `boneli onboard` (ADR-112, D4): the files checked
//! before anything is made, then [`crate::onboard`] on the adapters of
//! `boneli run` plus the production tally.
//!
//! - One `FsStore` per process is the build store and the evidence store,
//!   so the record, the build log and every reference they name resolve
//!   in the same root.
//! - The replica adapter loads under `[replica.agent]`'s policy
//!   (`Config::load_policy`), and the image store refuses an agent's pull
//!   that no pin admits (`startup`, ADR-112 D3).
//! - The builder's prepare egress and the environment job's API session
//!   are sessions of the same `EgressProcess`; the tally is a
//!   `UnixTally` with its sockets in this process's directory.
//! - The git adapter's root is `git-<build>` in that directory, removed at
//!   the end however the onboarding ended.
//! - The Claude Code binary is sealed on the `[env_builder.pod]` image,
//!   which the environment job's pod runs.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use boneli_agent_claude_code::{
    Access, BinaryLayer, BinarySpec, BuilderConfig, ClaudeCodeBuilder, Environment, Pin, Playbook,
    prepare_binary,
};
use boneli_app::{
    ContainerName, ContainerSpec, EnvironmentAgent, Evidence, Git, Ids, ImageOrigin, ImageRef,
    ImageStore, PLANT_TEMPLATES, ReplicaConfig, RepoUrl, RootfsRef, RunnerPlants, Sandbox,
};
use boneli_domain::{CommitSha, RunId};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig};
use boneli_oci::OciImageStore;
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::{ArtifactFetch, LoadPolicy, Parts};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_store_fs::FsStore;
use boneli_tally_socket::{HostError, UnixTally, UnixTallyConfig};

use super::{
    GitRoot, MAX_REPLICA_BYTES, Refused, Seams, binary_bytes, data_environment, data_factory,
    git_root, host_platform, refused,
};
use crate::config::{self, ClaudeCode, Config, EnvBuilderKeys};
use crate::egress::{self, Sessions};
use crate::ids::RandomIds;
use crate::log::{self, Level, Log};
use crate::onboard::{self, Builders, OnboardHost, Plan, Ports, WallClock};
use crate::pods::Replicas;
use crate::sandbox::{ADAPTERS, Adapter};
use crate::startup::{self, Runtime};
use crate::{EXIT_CONFIG, EXIT_FAILED, playbooks};

/// The environment job's one container.
pub const BUILDER_CONTAINER: &str = "app";

/// What the command line gives an onboarding.
#[derive(Clone, Debug)]
pub struct Files<'a> {
    /// `--config`.
    pub config: &'a Path,
    /// `--repository`.
    pub repo: &'a RepoUrl,
    /// `--commit`.
    pub commit: &'a CommitSha,
    /// `--replica`.
    pub replica: Option<&'a Path>,
}

/// What an agent's build needs beyond the configuration.
pub struct AgentInputs {
    /// `[agent.claude_code]`.
    pub claude: ClaudeCode,
    /// The `environment` playbook.
    pub playbook: Playbook,
    /// The credential.
    pub access: Access,
}

/// What the files give, every rule checked.
pub struct Inputs {
    /// The configuration.
    pub config: Config,
    /// Its `[env_builder]`.
    pub builder: EnvBuilderKeys,
    /// `--replica`'s configuration; `None` for an agent's build.
    pub operator: Option<ReplicaConfig>,
    /// An agent's build's own inputs; `None` for an operator's.
    pub agent: Option<AgentInputs>,
}

/// Reads and checks every file before anything is made: the
/// configuration, and `--replica` or the agent's settings, playbook and
/// token. Every problem is told, each with its file: a missing table does
/// not hide another one, nor a playbook or token problem (ADR-112, D4).
pub fn inputs(files: &Files<'_>) -> Result<Inputs, Vec<Refused>> {
    let config = config::load(files.config)
        .map_err(|e| vec![refused("config.error", files.config, e.problems)])?;
    let mut missing = Vec::new();
    let mut other = Vec::new();
    if config.env_builder.is_none() {
        missing.push("env_builder");
    }
    let mut operator = None;
    let mut agent = None;
    if let Some(path) = files.replica {
        match operator_replica(path, files.repo, files.commit) {
            Ok(replica) => operator = Some(replica),
            Err(e) => other.push(e),
        }
    } else {
        if config.replica_agent.is_none() {
            missing.push("replica.agent (an agent's build)");
        }
        match &config.claude_code {
            None => missing.push("agent.claude_code (an agent's build)"),
            Some(claude) => {
                let playbook = match playbooks::load(&claude.playbooks) {
                    Err(e) => {
                        other.push(refused("playbooks.error", &claude.playbooks, e.problems));
                        None
                    }
                    Ok(loaded) => {
                        if loaded.environment.is_none() {
                            other.push(refused(
                                "playbooks.error",
                                &claude.playbooks,
                                vec![String::from(
                                    "it has no environment playbook: an agent's build needs one",
                                )],
                            ));
                        }
                        loaded.environment
                    }
                };
                let access = super::access(claude).map_err(|e| other.push(e)).ok();
                if let (Some(playbook), Some(access)) = (playbook, access) {
                    agent = Some(AgentInputs {
                        claude: claude.clone(),
                        playbook,
                        access,
                    });
                }
            }
        }
    }
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(refused(
            "config.error",
            files.config,
            missing
                .into_iter()
                .map(|what| format!("{what} is missing: onboard needs it"))
                .collect(),
        ));
    }
    problems.extend(other);
    match (problems.is_empty(), config.env_builder.clone()) {
        (true, Some(builder)) => Ok(Inputs {
            config,
            builder,
            operator,
            agent,
        }),
        _ => Err(problems),
    }
}

/// The operator's configuration at `path`, run unjudged. A
/// `[repository]` in it must name `repo` and `commit` exactly; the error
/// names neither value.
pub fn operator_replica(
    path: &Path,
    repo: &RepoUrl,
    commit: &CommitSha,
) -> Result<ReplicaConfig, Refused> {
    let bytes = config::read_operator_file(path, MAX_REPLICA_BYTES)
        .map_err(|e| refused("replica.error", path, vec![e]))?;
    let replica = ReplicaConfig {
        bytes,
        origin: ImageOrigin::Operator,
    };
    let loaded = boneli_replica_toml::load(&replica, &LoadPolicy::default())
        .map_err(|e| refused("replica.error", path, vec![e.to_string()]))?;
    if let Some(repository) = &loaded.repository
        && (repository.url != repo.as_str() || repository.commit != commit.as_str())
    {
        return Err(refused(
            "replica.error",
            path,
            vec![String::from(
                "its [repository] names another repository or commit than --repository and --commit",
            )],
        ));
    }
    Ok(replica)
}

/// Runs `boneli onboard` and gives its exit code.
pub fn command(files: &Files<'_>, out: &mut dyn Write, log: &Log) -> u8 {
    match Seams::production() {
        Ok(seams) => with(files, ADAPTERS, seams, out, log),
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            EXIT_CONFIG
        }
    }
}

fn start_failed(log: &Log, why: String) {
    log.event(Level::Error, "start.failed", [("error", why.into())]);
}

/// Runs `boneli onboard` with the adapters `adapters` and the wiring
/// `seams`.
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
            start_failed(log, why);
            return EXIT_CONFIG;
        }
    };
    let inputs = match inputs(files) {
        Ok(inputs) => inputs,
        Err(refusals) => {
            for e in refusals {
                for problem in e.problems {
                    let fields = [("file", log::path(&e.file)), ("error", problem.into())];
                    log.event(Level::Error, e.event, fields);
                }
            }
            return EXIT_CONFIG;
        }
    };
    // The build's repository and commit: an agent's `[repository]` must
    // name them, and the adoption writes them (ADR-112, D4). The flags
    // were held to the same rule (`args`); a caller that built `files`
    // itself is held to it here, before anything starts.
    let policy = match inputs
        .config
        .load_policy()
        .for_repository(files.repo.as_str(), files.commit.as_str())
    {
        Ok(policy) => policy,
        Err(problem) => {
            let fields = [("error", crate::args::pair_refused(problem).into())];
            log.event(Level::Error, "usage.error", fields);
            return EXIT_CONFIG;
        }
    };
    let runtime = match startup::start_over(&inputs.config, adapters, seams.images_dial.take(), log)
    {
        Ok(runtime) => runtime,
        Err(why) => {
            start_failed(log, why);
            return EXIT_CONFIG;
        }
    };
    let store = match FsStore::open(&inputs.config.store_root) {
        Ok(store) => store,
        Err(e) => {
            start_failed(log, format!("store.root: {e}"));
            return EXIT_CONFIG;
        }
    };
    let ids = match RandomIds::new() {
        Ok(ids) => ids,
        Err(e) => {
            start_failed(log, e);
            return EXIT_CONFIG;
        }
    };
    wired(
        files, &inputs, policy, runtime, &store, ids, seams, platform, out, log,
    )
}

/// Ids whose first is drawn ahead: the build's, which names the git root
/// before the build starts.
struct FirstId<'a> {
    first: RefCell<Option<RunId>>,
    rest: &'a dyn Ids,
}

impl Ids for FirstId<'_> {
    fn run_id(&self) -> RunId {
        self.first
            .borrow_mut()
            .take()
            .unwrap_or_else(|| self.rest.run_id())
    }
}

/// A pulled image: its root filesystem and its `Env`.
type Pulled = (RootfsRef, Vec<(String, String)>);

/// The host's side of an onboarding: the binary's layer, sealed on the
/// builder pod's image, and the git root.
struct CliHost<'a> {
    images: &'a OciImageStore,
    image: ImageRef,
    user: u32,
    binary: Option<&'a Path>,
    pin: Pin,
    sealed: Cell<bool>,
    pulled: RefCell<Option<Pulled>>,
    sandbox: &'a dyn Sandbox,
    git_root: &'a GitRoot,
}

impl CliHost<'_> {
    /// The builder pod's image: its root filesystem and its `Env`, pulled
    /// once.
    fn pod_image(&self) -> Result<(RootfsRef, Vec<(String, String)>), String> {
        if let Some(pulled) = self.pulled.borrow().as_ref() {
            return Ok(pulled.clone());
        }
        let pulled = self
            .images
            .pull(&self.image)
            .map_err(|e| format!("the builder pod's image: {e}"))?;
        let config = self
            .images
            .config(&pulled.rootfs)
            .map_err(|e| format!("the builder pod's image: {e}"))?;
        let image = (pulled.rootfs, data_environment(&config.env, &[]));
        *self.pulled.borrow_mut() = Some(image.clone());
        Ok(image)
    }
}

impl OnboardHost for CliHost<'_> {
    fn seal_binary(&self) -> Result<BinaryLayer, String> {
        let path = self
            .binary
            .ok_or_else(|| String::from("an operator's build seals no binary"))?;
        let bytes = binary_bytes(&self.sealed, path, &self.pin)?;
        let (rootfs, _) = self.pod_image()?;
        let spec = BinarySpec {
            rootfs,
            user: self.user,
        };
        prepare_binary(self.sandbox, &spec, bytes, &self.pin).map_err(|e| e.to_string())
    }

    fn release_binary(&self, binary: &BinaryLayer) -> Result<(), String> {
        self.sandbox
            .release(&binary.layer)
            .map_err(|e| e.to_string())
    }

    fn end(&self) -> Result<(), String> {
        self.git_root.remove()
    }
}

/// The environment agent of an agent's build: `ClaudeCodeBuilder` on the
/// builder pod's image.
struct CliBuilders<'a> {
    git: &'a dyn Git,
    sandbox: &'a dyn Sandbox,
    evidence: &'a dyn Evidence,
    host: &'a CliHost<'a>,
    repo: &'a RepoUrl,
    keys: &'a EnvBuilderKeys,
    agent: Option<&'a AgentInputs>,
}

impl Builders for CliBuilders<'_> {
    fn environment<'b>(
        &'b self,
        binary: &BinaryLayer,
        egress_socket: &str,
    ) -> Result<Box<dyn EnvironmentAgent + 'b>, String> {
        let agent = self
            .agent
            .ok_or_else(|| String::from("an operator's build has no agent"))?;
        let (rootfs, base_environment) = self.host.pod_image()?;
        let name = ContainerName::parse(BUILDER_CONTAINER)
            .map_err(|e| format!("the builder pod's container: {e:?}"))?;
        let config = BuilderConfig {
            repo: self.repo.clone(),
            access: agent.access.clone(),
            playbook: agent.playbook.clone(),
            environment: Environment {
                containers: vec![ContainerSpec { name, rootfs }],
                dependencies: Vec::new(),
                services: Vec::new(),
                limits: self.keys.pod.limits,
                user: self.keys.pod.user,
                base_environment,
            },
            binary: binary.clone(),
            egress_socket: egress_socket.to_owned(),
            proxy_port: agent.claude.proxy_port,
            shim_path: SHIM_PATH.to_owned(),
            model: self.keys.job.model.clone(),
            max_turns: self.keys.job.max_turns,
            limits: self.keys.job.limits,
            max_job_cost_micro_usd: self.keys.job.max_job_cost_micro_usd,
        };
        let builder = ClaudeCodeBuilder::new(config, self.git, self.sandbox, self.evidence)
            .map_err(|e| format!("the environment agent's configuration: {e}"))?;
        Ok(Box::new(builder))
    }
}

#[allow(clippy::too_many_arguments)]
fn wired(
    files: &Files<'_>,
    inputs: &Inputs,
    policy: LoadPolicy,
    runtime: Runtime,
    store: &FsStore,
    ids: RandomIds,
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
        disk: _,
    } = runtime;
    let sandbox: Arc<dyn Sandbox> = Arc::from(sandbox);
    // Its sockets lie in this process's directory, and it ends before it.
    let tally = match UnixTally::new(UnixTallyConfig {
        sockets: work.path().to_path_buf(),
    }) {
        Ok(tally) => tally,
        Err(e @ (HostError::NoPassRights | HostError::Check { .. })) => {
            start_failed(log, format!("the tally: {e}"));
            return EXIT_CONFIG;
        }
    };
    let build = ids.run_id();
    let root = GitRoot::new(git_root(work.path(), build.as_str()), log);
    let ids = FirstId {
        first: RefCell::new(Some(build)),
        rest: &ids,
    };
    let git_cli = match GitCli::open(GitCliConfig {
        git: seams.git.clone(),
        root: root.path().to_path_buf(),
        transports: seams.transports,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    }) {
        Ok(git) => git,
        Err(e) => {
            start_failed(log, format!("the git adapter: {e}"));
            return EXIT_FAILED;
        }
    };
    let replicas = match Replicas::new(Parts {
        images: Arc::clone(&images),
        sandbox: Arc::clone(&sandbox),
        data: data_factory(Arc::clone(&sandbox), Arc::clone(&images)),
        data_prefix: super::DATA_PREFIX.to_owned(),
        shim_path: SHIM_PATH.to_owned(),
        platform: platform.to_owned(),
        user: inputs.config.replica_user,
        policy,
        artifacts: Some(ArtifactFetch {
            dial: Box::new(dial),
            timeouts: ArtifactTimeouts::default(),
        }),
    }) {
        Ok(replicas) => replicas,
        Err(e) => {
            start_failed(log, format!("the replica adapter: {e:?}"));
            return EXIT_FAILED;
        }
    };
    let egress = egress::process(&inputs.config.egress, &work);
    let git_view = seams.git_view.as_ref().map(|view| view(&git_cli));
    let git: &dyn Git = git_view.as_deref().unwrap_or(&git_cli);
    let sandbox_view = seams.sandbox_view.as_ref().map(|view| view(&*sandbox));
    let agent_sandbox: &dyn Sandbox = sandbox_view.as_deref().unwrap_or(&*sandbox);
    let sessions_view = seams.sessions_view.as_ref().map(|view| view(&egress));
    let sessions: &dyn Sessions = sessions_view.as_deref().unwrap_or(&egress);
    let pod = &inputs.builder.pod;
    let host = CliHost {
        images: &images,
        image: ImageRef {
            name: pod.image.image.clone(),
            digest: pod.image.digest.clone(),
            platform: platform.to_owned(),
            origin: ImageOrigin::Operator,
        },
        user: pod.user,
        binary: inputs.agent.as_ref().map(|a| a.claude.binary.as_path()),
        pin: seams.pin,
        sealed: Cell::new(false),
        pulled: RefCell::new(None),
        sandbox: agent_sandbox,
        git_root: &root,
    };
    let builders = CliBuilders {
        git,
        sandbox: agent_sandbox,
        evidence: store,
        host: &host,
        repo: files.repo,
        keys: &inputs.builder,
        agent: inputs.agent.as_ref(),
    };
    let clock = WallClock::new();
    let ports = Ports {
        git,
        replica: &replicas,
        egress: &egress,
        tally: &tally,
        builds: store,
        evidence: store,
        clock: &clock,
        ids: &ids,
        sessions,
        host: &host,
        builders: &builders,
        log,
    };
    let plan = Plan {
        repo: files.repo.clone(),
        commit: files.commit.clone(),
        operator: inputs.operator.clone(),
        budget: inputs.builder.budget,
        runners: PLANT_TEMPLATES
            .iter()
            .copied()
            .map(RunnerPlants::from)
            .collect(),
    };
    let report = onboard::onboard(&ports, &plan);
    // A closed standard output is the reader's choice; the exit code says
    // the same.
    let _ = writeln!(out, "{}", report.line());
    // The order things end in: the pods before the sandbox, the sandbox
    // before the images, everything before the directory it wrote below.
    drop(host);
    drop(sessions_view);
    drop(egress);
    drop(git_view);
    drop(git_cli);
    drop(root);
    drop(sandbox_view);
    drop(replicas);
    drop(tally);
    drop(sandbox);
    drop(images);
    drop(work);
    report.exit_code()
}

#[cfg(test)]
mod tests;
