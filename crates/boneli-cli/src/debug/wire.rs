//! The real adapters of `boneli debug` (ADR-114, D2, D4 and D8), in the
//! style of [`crate::wire`], whose inputs, host and seams it reuses.
//!
//! - **Inputs**, read before anything is made: the files of `boneli run`
//!   (configuration, playbooks, ticket, the replica under
//!   `LoadPolicy::default()` with the operator's origin, the token), then
//!   `[debug]`, then the forge: with `[forge.github]` the replica's
//!   repository must be the forge's ([`crate::forge::repository_problem`]),
//!   and unless `--dry-run` the App's key is read. A run that is not dry
//!   refuses to start without `[forge.github]`. Then the store opens and a
//!   `--previous` run is checked ([`super::check_previous`]); after the
//!   start, the adapters open and the forge says whether its branch
//!   contains `--base` ([`super::check_target`]). Each refusal and each
//!   start failure ends the command with 2 before any stage runs and with
//!   no summary ([`start_failed`], ADR-114 D9).
//! - **One repository value**: the replica's `[repository] url` goes to the
//!   request, every job's agent, the verifier and the credentials, and the
//!   forge pushes to the same URL (checked above).
//! - **Credentials**: the git adapter gets [`TokenCredentials`] for the
//!   forge's URL only, or none under `--dry-run`, which opens no App and
//!   mints no token, so a dry run reaches public and `file://`
//!   repositories only (ADR-114, D8).
//! - **The replica adapter in one `Arc`**, shared by the job pods and the
//!   run's `ReplicaVerifier`, as the acceptance driver shares them.
//! - The forge is `GitHubForge`, or `MemoryForge` under `--dry-run`; the
//!   clock is [`Monotonic`]; the run's ids start with the id drawn for the
//!   git root ([`FirstThen`]).

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;
use std::sync::Arc;

use boneli_agent_claude_code::{Access, ClaudeCodeAgent, ClaudeCodeConfig, Playbooks};
use boneli_app::{
    DataSnapshot, Evidence, Forge, Git, Ids, ImageStore, JobFailure, PreparedId, Replica, RepoUrl,
    Sandbox,
};
use boneli_domain::{CommitSha, RunId};
use boneli_forge_github::{App, ForgeConfig, GitHubForge, InstallationTokens};
use boneli_git_cli::{Credentials, DEFAULT_MAX_NODES, GitCli, GitCliConfig};
use boneli_memory::MemoryForge;
use boneli_replica_toml::{ArtifactFetch, LoadPolicy, Parts, ReplicaPods};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_store_fs::FsStore;
use boneli_verifier_replica::{BaseCheck, ReplicaVerifier, VerifierConfig};

use super::{
    DebugPlan, DebugPorts, JobAgent, JobAgents, JobSession, RunVerifier, Verifiers, check_previous,
    check_target, plan_id,
};
use crate::EXIT_CONFIG;
use crate::clock::Monotonic;
use crate::config::{ClaudeCode, DebugKeys, ForgeKeys};
use crate::egress::{self, Sessions};
use crate::forge::{TokenCredentials, TokenSource, open_app, open_tokens, repository_problem};
use crate::ids::{FirstThen, RandomIds, Shared};
use crate::log::{self, Level, Log};
use crate::pods::{AgentPods, Replicas};
use crate::sandbox::{ADAPTERS, Adapter};
use crate::startup::{self, Runtime};
use crate::wire::{
    self as run_wire, CliHost, DATA_PREFIX, Files, GitRoot, Inputs, Refused, Seams, agent_config,
    data_factory, git_root, host_platform,
};

/// What `debug` takes beside the three files.
#[derive(Clone, Debug)]
pub struct DebugArgs {
    /// `--base`.
    pub base: CommitSha,
    /// `--previous`.
    pub previous: Option<RunId>,
    /// `--dry-run`.
    pub dry_run: bool,
}

/// Runs `boneli debug` and gives its exit code.
pub fn command(files: &Files<'_>, args: &DebugArgs, out: &mut dyn Write, log: &Log) -> u8 {
    match Seams::production() {
        Ok(seams) => with(files, args, ADAPTERS, seams, out, log),
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            EXIT_CONFIG
        }
    }
}

/// What a debug run's files give, every rule checked.
pub struct DebugInputs {
    /// What `boneli run` reads.
    pub run: Inputs,
    /// `[debug]`.
    pub debug: DebugKeys,
    /// `[forge.github]` and its App; `None` under `--dry-run`, which opens
    /// none.
    pub forge: Option<(ForgeKeys, App)>,
}

fn refused(event: &'static str, file: &std::path::Path, problem: String) -> Refused {
    Refused {
        event,
        file: file.to_path_buf(),
        problems: vec![problem],
    }
}

/// Reads and checks every file of a debug run before anything is made.
pub fn inputs(files: &Files<'_>, dry_run: bool, platform: &str) -> Result<DebugInputs, Refused> {
    let run = run_wire::inputs(files, platform)?;
    let debug = run.config.debug.ok_or_else(|| {
        refused(
            "config.error",
            files.config,
            String::from("debug is missing: debug needs [debug.budget]"),
        )
    })?;
    let forge = match (&run.config.forge, dry_run) {
        (None, true) => None,
        (None, false) => {
            return Err(refused(
                "config.error",
                files.config,
                String::from(
                    "forge.github is missing: debug opens its pull request there; \
                     --dry-run runs without it",
                ),
            ));
        }
        (Some(keys), _) => {
            // A dry run proves the live configuration: the same rule.
            if let Some(problem) = repository_problem(&run.repo, &keys.repository) {
                return Err(refused("replica.error", files.replica, problem));
            }
            if dry_run {
                None
            } else {
                // The configuration file, not the key's path, as `check`
                // logs it: a path is the operator's own (ADR-114, D1).
                let app = open_app(keys).map_err(|e| refused("config.error", files.config, e))?;
                Some((keys.clone(), app))
            }
        }
    };
    Ok(DebugInputs { run, debug, forge })
}

/// Logs a start that failed before any stage and gives its exit code, 2
/// (ADR-114, D9): nothing was fetched, no pod ran, nothing was paid and no
/// summary was stored.
pub fn start_failed(log: &Log, why: String) -> u8 {
    log.event(Level::Error, "start.failed", [("error", why.into())]);
    EXIT_CONFIG
}

/// The git adapter of a run.
pub fn open_git(config: GitCliConfig) -> Result<Arc<GitCli>, String> {
    GitCli::open(config)
        .map(Arc::new)
        .map_err(|e| format!("the git adapter: {e}"))
}

/// The replica adapter of a run, from its parts.
pub fn open_replicas<I, S, D>(parts: Parts<I, S, D>) -> Result<ReplicaPods<I, S, D>, String>
where
    I: ImageStore + ?Sized,
    S: Sandbox + ?Sized,
    D: DataSnapshot,
{
    ReplicaPods::new(parts).map_err(|e| format!("the replica adapter: {e:?}"))
}

/// The forge of a run: `GitHubForge` on `tokens` pushing through `git`, or
/// `MemoryForge` under `--dry-run` (no tokens).
pub fn open_forge(
    tokens: Option<(ForgeKeys, Arc<InstallationTokens>)>,
    git: Arc<dyn Git + Send + Sync>,
) -> Result<Box<dyn Forge>, String> {
    let Some((keys, tokens)) = tokens else {
        return Ok(Box::new(MemoryForge::new()));
    };
    let config = ForgeConfig {
        commit_name: keys.commit_name.clone(),
        commit_email: keys.commit_email.clone(),
        base_branch: keys.base_branch.clone(),
    };
    GitHubForge::new(tokens, git, config)
        .map(|forge| Box::new(forge) as Box<dyn Forge>)
        .map_err(|e| format!("the forge: {e}"))
}

/// The git credentials of a run: the forge's token for its own URL, or
/// none (a dry run).
pub fn credentials(tokens: Option<Arc<dyn TokenSource>>) -> Option<Arc<dyn Credentials>> {
    tokens.map(|t| Arc::new(TokenCredentials(t)) as Arc<dyn Credentials>)
}

/// The run's verifier: `ReplicaVerifier` on the run's repository and
/// prepared layer, over the shared git and replica adapters.
pub struct ReplicaVerifiers<G: ?Sized, R: ?Sized, I: ?Sized> {
    /// The git adapter.
    pub git: Arc<G>,
    /// The replica adapter.
    pub replicas: Arc<R>,
    /// The ids of the per-fix probe (ADR-091, D3).
    pub ids: Arc<I>,
}

impl<G, R, I> RunVerifier for ReplicaVerifier<G, R, I>
where
    G: Git + ?Sized,
    R: Replica + ?Sized,
    I: Ids + ?Sized,
{
    fn check_base(&self, base: &CommitSha) -> Result<BaseCheck, JobFailure> {
        ReplicaVerifier::check_base(self, base)
    }
}

impl<G, R, I> Verifiers for ReplicaVerifiers<G, R, I>
where
    G: Git + ?Sized,
    R: Replica + ?Sized,
    I: Ids + ?Sized,
{
    fn verifier(&self, repo: &RepoUrl, prepared: &PreparedId) -> Box<dyn RunVerifier + '_> {
        Box::new(ReplicaVerifier::new(
            Arc::clone(&self.git),
            Arc::clone(&self.replicas),
            Arc::clone(&self.ids),
            VerifierConfig {
                repo: repo.clone(),
                prepared: prepared.clone(),
            },
        ))
    }
}

impl JobAgent for ClaudeCodeAgent<'_> {
    fn records(&self) -> Vec<boneli_agent_claude_code::JobRecord> {
        ClaudeCodeAgent::records(self)
    }
}

/// The Claude Code adapter of each job of a debug run or of a round.
pub(crate) struct ClaudeJobAgents<'a> {
    pub(crate) git: &'a dyn Git,
    pub(crate) sandbox: &'a dyn Sandbox,
    pub(crate) evidence: &'a dyn Evidence,
    pub(crate) access: &'a Access,
    pub(crate) playbooks: &'a Playbooks,
    pub(crate) claude: &'a ClaudeCode,
    /// `ClaudeCodeConfig::one_model`: a round's jobs keep their model, those
    /// of a debug run take claude as it is.
    pub(crate) one_model: bool,
}

impl ClaudeJobAgents<'_> {
    /// The adapter's configuration for the job of `session`.
    pub(crate) fn config(&self, session: JobSession<'_>) -> ClaudeCodeConfig {
        let config = agent_config(
            self.claude,
            session.repo,
            self.access,
            self.playbooks,
            session.pods,
            session.binary,
            session.egress_socket,
        );
        ClaudeCodeConfig {
            one_model: self.one_model,
            ..config
        }
    }
}

impl JobAgents for ClaudeJobAgents<'_> {
    fn agent<'s>(&'s self, session: JobSession<'_>) -> Result<Box<dyn JobAgent + 's>, String> {
        let config = self.config(session);
        ClaudeCodeAgent::new(config, self.git, self.sandbox, self.evidence)
            .map(|agent| Box::new(agent) as Box<dyn JobAgent + 's>)
            .map_err(|e| e.to_string())
    }
}

/// Runs `boneli debug` with the adapters `adapters` and the wiring
/// `seams`.
pub fn with(
    files: &Files<'_>,
    args: &DebugArgs,
    adapters: &[Adapter],
    mut seams: Seams,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let platform = match host_platform() {
        Ok(platform) => platform,
        Err(why) => return start_failed(log, why),
    };
    let inputs = match inputs(files, args.dry_run, platform) {
        Ok(inputs) => inputs,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(&e.file)), ("error", problem.into())];
                log.event(Level::Error, e.event, fields);
            }
            return EXIT_CONFIG;
        }
    };
    let config = &inputs.run.config;
    let store = match FsStore::open(&config.store_root) {
        Ok(store) => store,
        Err(e) => return start_failed(log, format!("store.root: {e}")),
    };
    if let Some(previous) = &args.previous
        && !check_previous(&store, previous, &inputs.run.ticket, args.dry_run, log)
    {
        return EXIT_CONFIG;
    }
    let runtime = match startup::start_over(config, adapters, seams.images_dial.take(), log) {
        Ok(runtime) => runtime,
        Err(why) => return start_failed(log, why),
    };
    let ids = match RandomIds::new() {
        Ok(ids) => Arc::new(ids),
        Err(e) => return start_failed(log, e),
    };
    wired(
        inputs, args, runtime, &store, ids, seams, platform, out, log,
    )
}

#[allow(clippy::too_many_arguments)]
fn wired(
    inputs: DebugInputs,
    args: &DebugArgs,
    runtime: Runtime,
    store: &FsStore,
    ids: Arc<RandomIds>,
    seams: Seams,
    platform: &str,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let DebugInputs {
        run: inputs,
        debug: keys,
        forge,
    } = inputs;
    let Runtime {
        sandbox,
        images,
        dial,
        work,
        adapter: _,
        disk,
    } = runtime;
    let sandbox: Arc<dyn Sandbox> = Arc::from(sandbox);
    // The run's id, drawn now: it names the git root, and `FirstThen` gives
    // it to the run, so the run log and the summary carry it too. A dry
    // run's starts with `dry-` (ADR-114, D8).
    let run_id = plan_id(&*ids, args.dry_run);
    let root = GitRoot::new(git_root(work.path(), run_id.as_str()), log);
    let tokens = forge.map(|(keys, app)| {
        let tokens = open_tokens(app, &keys, dial.clone());
        (keys, tokens)
    });
    let git_cli = match open_git(GitCliConfig {
        git: seams.git.clone(),
        root: root.path().to_path_buf(),
        transports: seams.transports,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: credentials(
            tokens
                .as_ref()
                .map(|(_, t)| Arc::clone(t) as Arc<dyn TokenSource>),
        ),
    }) {
        Ok(git) => git,
        Err(why) => return start_failed(log, why),
    };
    let replicas: Result<Replicas, String> = open_replicas(Parts {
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
            timeouts: boneli_replica_toml::artifact::ArtifactTimeouts::default(),
        }),
    });
    // One adapter for the job pods and the verifier. The sandbox behind it
    // is `dyn Sandbox`, neither `Send` nor `Sync`, and nothing here leaves
    // this thread: the `Arc` is the verifier's signature, not a share.
    #[expect(
        clippy::arc_with_non_send_sync,
        reason = "ReplicaVerifier takes its replica as an Arc; this process uses it on one thread"
    )]
    let replicas = match replicas {
        Ok(replicas) => Arc::new(replicas),
        Err(why) => return start_failed(log, why),
    };
    let forge = match open_forge(tokens, Arc::clone(&git_cli) as Arc<dyn Git + Send + Sync>) {
        Ok(forge) => forge,
        Err(why) => return start_failed(log, why),
    };
    // Before any stage, and so before any paid job (ADR-114, D3). Under a
    // live forge this is the run's first request to GitHub, and it mints
    // the installation token.
    if !check_target(&*forge, &args.base, log) {
        return EXIT_CONFIG;
    }
    let pods: Rc<dyn AgentPods> = Rc::new(Arc::clone(&replicas));
    let verifiers = ReplicaVerifiers {
        git: Arc::clone(&git_cli),
        replicas: Arc::clone(&replicas),
        ids: Arc::clone(&ids),
    };
    let egress = egress::process(&inputs.config.egress, &work);
    let git_view = seams.git_view.as_ref().map(|view| view(&*git_cli));
    let git: &dyn Git = git_view.as_deref().unwrap_or(&*git_cli);
    let sandbox_view = seams.sandbox_view.as_ref().map(|view| view(&*sandbox));
    let agent_sandbox: &dyn Sandbox = sandbox_view.as_deref().unwrap_or(&*sandbox);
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
    let agents = ClaudeJobAgents {
        git,
        sandbox: agent_sandbox,
        evidence: store,
        access: &inputs.access,
        playbooks: &inputs.playbooks,
        claude: &inputs.claude,
        one_model: false,
    };
    let clock = Monotonic::new();
    let run_ids = FirstThen::new(run_id.clone(), Arc::clone(&ids));
    let plan = DebugPlan {
        run: run_id,
        replica: inputs.replica.clone(),
        repo: inputs.repo.clone(),
        base: args.base.clone(),
        replica_commit: inputs.commit.clone(),
        first: inputs.first.0.clone(),
        ticket: inputs.ticket.clone(),
        budget: keys.budget,
        patch_limits: keys.patch_limits,
        previous: args.previous.clone(),
        dry_run: args.dry_run,
        extra: seams.extra,
    };
    let ports = DebugPorts {
        git,
        pods: Rc::clone(&pods),
        sandbox: agent_sandbox,
        sessions,
        evidence: store,
        events: store,
        host: &host,
        agents: &agents,
        verifiers: &verifiers,
        forge: &*forge,
        clock: &clock,
        ids: &run_ids,
        pod_ids: Rc::new(Shared(Arc::clone(&ids))),
        log,
    };
    let (summary, stored) = super::debug(&ports, &plan);
    let line = super::report::report(log, &summary, stored.as_ref(), store.root());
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
    drop(forge);
    drop(verifiers);
    drop(git_view);
    drop(git_cli);
    drop(root);
    drop(sandbox_view);
    drop(pods);
    drop(replicas);
    drop(sandbox);
    drop(images);
    drop(work);
    super::exit_code(&summary, stored.as_ref())
}
