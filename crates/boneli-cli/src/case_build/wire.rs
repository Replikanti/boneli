//! The real adapters of `boneli case build` (ADR-119, D1 to D3), in the
//! style of [`crate::debug::wire`].
//!
//! - **Before anything is made**, in this order, each refusal ending the
//!   command with 2: the configuration; the rules of `--cases` and `--out`
//!   and the lock of the latter ([`crate::case_dirs`]); the case set's
//!   listing; the one id `--case` names. Then the run store and the start
//!   every sandbox command makes, which also ends with 2 when it fails.
//!   A refusal names the flag and the rule, never a value.
//! - **[`CaseAdapters`]** are what a benchmark command opens once: the
//!   sandbox, the images and the policy, the egress, the shim and the host
//!   overrides are all the configuration's. Each case gets a git adapter
//!   on a root of its own in the process's work directory, `file://` and
//!   HTTPS, with no credentials: only the repositories of the case rule,
//!   which are local, ever reach it ([`crate::case_dirs::Repositories`]).
//! - The prepares' egress logs go to the run store, as those of `boneli
//!   debug`.

use std::cell::Cell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use boneli_app::{Cases, CasesError, Evidence, Git, Sandbox};
use boneli_cases_toml::TomlCases;
use boneli_domain::CaseId;
use boneli_egress_process::EgressProcess;
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_oci::OciImageStore;
use boneli_replica_toml::{ArtifactFetch, LoadPolicy, Parts};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_store_fs::FsStore;

use super::{BuildPorts, CaseGitError, CaseGits, case_build};
use crate::case_dirs::{CASES, CaseDirs, DirRefused, Project};
use crate::clock::Monotonic;
use crate::config::{self, Config};
use crate::debug::Verifiers;
use crate::debug::wire::{ReplicaVerifiers, open_git, open_replicas, start_failed};
use crate::egress::{self, Sessions};
use crate::ids::RandomIds;
use crate::log::{self, Level, Log};
use crate::pods::{AgentPods, Replicas};
use crate::rigs::RigPorts;
use crate::sandbox::{ADAPTERS, Adapter};
use crate::startup::{self, Runtime};
use crate::wire::{
    DATA_PREFIX, GitRoot, GitView, Seams, SessionsView, data_factory, git_root, host_platform,
};
use crate::work::WorkDir;
use crate::{EXIT_CONFIG, EXIT_FAILED};

/// The flag of the one case to build.
pub const CASE: &str = "--case";

/// What `case build` takes.
#[derive(Clone, Copy, Debug)]
pub struct CaseBuildArgs<'a> {
    /// `--config`.
    pub config: &'a Path,
    /// `--cases`.
    pub cases: &'a Path,
    /// `--out`.
    pub out: &'a Path,
    /// `--case`: the one case to build; `None` for every case.
    pub case: Option<&'a CaseId>,
}

/// Runs `boneli case build` and gives its exit code.
pub fn command(args: &CaseBuildArgs<'_>, out: &mut dyn Write, log: &Log) -> u8 {
    match Seams::production() {
        Ok(seams) => with(args, ADAPTERS, seams, out, log),
        Err(why) => start_failed(log, why),
    }
}

/// The adapters a benchmark command opens once. They end in the order of
/// the fields: the egress sessions, the pods, the sandbox, the images, and
/// the directory they all wrote below last.
pub struct CaseAdapters {
    egress: EgressProcess,
    pub(crate) replicas: Arc<Replicas>,
    pub(crate) sandbox: Arc<dyn Sandbox>,
    pub(crate) images: Arc<OciImageStore>,
    pub(crate) ids: Arc<RandomIds>,
    pub(crate) clock: Monotonic,
    git: PathBuf,
    git_view: Option<GitView>,
    sessions_view: Option<SessionsView>,
    /// How many git roots were made.
    roots: Cell<u32>,
    pub(crate) log: Log,
    work: WorkDir,
}

impl CaseAdapters {
    /// Opens them as `config` says, with the sandbox adapters `adapters`
    /// and the wiring `seams`. An error is a start that failed.
    pub fn open(
        config: &Config,
        adapters: &[Adapter],
        mut seams: Seams,
        log: &Log,
    ) -> Result<CaseAdapters, String> {
        let platform = host_platform()?;
        let Runtime {
            sandbox,
            images,
            dial,
            work,
            adapter: _,
            disk: _,
        } = startup::start_over(config, adapters, seams.images_dial.take(), log)?;
        let sandbox: Arc<dyn Sandbox> = Arc::from(sandbox);
        let ids = Arc::new(RandomIds::new()?);
        let replicas: Replicas = open_replicas(Parts {
            images: Arc::clone(&images),
            sandbox: Arc::clone(&sandbox),
            data: data_factory(Arc::clone(&sandbox), Arc::clone(&images)),
            data_prefix: DATA_PREFIX.to_owned(),
            shim_path: SHIM_PATH.to_owned(),
            platform: platform.to_owned(),
            user: config.replica_user,
            policy: LoadPolicy::default(),
            artifacts: Some(ArtifactFetch {
                dial: Box::new(dial),
                timeouts: boneli_replica_toml::artifact::ArtifactTimeouts::default(),
            }),
        })?;
        // The sandbox behind it is `dyn Sandbox`, neither `Send` nor
        // `Sync`: the `Arc` is the verifier's signature, not a share.
        #[expect(
            clippy::arc_with_non_send_sync,
            reason = "ReplicaVerifier takes its replica as an Arc; this process uses it on one thread"
        )]
        let replicas = Arc::new(replicas);
        Ok(CaseAdapters {
            egress: egress::process(&config.egress, &work),
            replicas,
            sandbox,
            images,
            ids,
            clock: Monotonic::new(),
            git: seams.git,
            git_view: seams.git_view,
            sessions_view: seams.sessions_view,
            roots: Cell::new(0),
            log: log.clone(),
            work,
        })
    }

    /// Ends the adapters in the order of the fields and removes the
    /// directory they wrote below. When it stays, says so in the log and
    /// gives `false`.
    pub fn close(self) -> bool {
        let CaseAdapters {
            egress,
            replicas,
            sandbox,
            images,
            log,
            work,
            ..
        } = self;
        drop(egress);
        drop(replicas);
        drop(sandbox);
        drop(images);
        let path = log::path(work.path());
        match work.close() {
            Ok(()) => true,
            Err(why) => {
                log.event(
                    Level::Error,
                    "work.kept",
                    [("path", path), ("cause", why.into())],
                );
                false
            }
        }
    }

    /// The pods the measured round's jobs run in.
    pub fn agent_pods(&self) -> Rc<dyn AgentPods> {
        Rc::new(Arc::clone(&self.replicas))
    }

    /// Hands `run` the ports the rigs of every case share, with the
    /// evidence in `evidence`.
    pub fn on_rig_ports<T>(
        &self,
        evidence: &dyn Evidence,
        run: impl FnOnce(RigPorts<'_>) -> T,
    ) -> T {
        self.on_sessions(|sessions| {
            run(RigPorts {
                replica: &*self.replicas,
                sessions,
                evidence,
                clock: &self.clock,
                log: &self.log,
            })
        })
    }

    /// Hands `run` the egress sessions, through the view of [`Seams`].
    pub(crate) fn on_sessions<T>(&self, run: impl FnOnce(&dyn Sessions) -> T) -> T {
        let view = self.sessions_view.as_ref().map(|view| view(&self.egress));
        run(view.as_deref().unwrap_or(&self.egress))
    }
}

/// A git root of its own, the git adapter on it and that adapter's
/// verifiers.
pub(crate) struct OwnRoot {
    pub(crate) git: Arc<GitCli>,
    pub(crate) verifiers: ReplicaVerifiers<GitCli, Replicas, RandomIds>,
    pub(crate) root: GitRoot,
}

impl CaseAdapters {
    /// A new root below the process's work directory, for `file://` and
    /// HTTPS and with no credentials.
    pub(crate) fn own_root(&self) -> Result<OwnRoot, String> {
        let number = self.roots.get() + 1;
        self.roots.set(number);
        let path = git_root(self.work.path(), &format!("case-{number}"));
        let root = GitRoot::new(path, &self.log);
        let git = open_git(GitCliConfig {
            git: self.git.clone(),
            root: root.path().to_path_buf(),
            transports: Transports::HttpsAndFile,
            max_workspace_nodes: DEFAULT_MAX_NODES,
            credentials: None,
        })?;
        let verifiers = ReplicaVerifiers {
            git: Arc::clone(&git),
            replicas: Arc::clone(&self.replicas),
            ids: Arc::clone(&self.ids),
        };
        Ok(OwnRoot {
            git,
            verifiers,
            root,
        })
    }
}

impl CaseGits for CaseAdapters {
    fn with(&self, run: &mut dyn FnMut(&dyn Git, &dyn Verifiers)) -> Result<(), CaseGitError> {
        let OwnRoot {
            git,
            verifiers,
            root,
        } = self.own_root().map_err(CaseGitError::Open)?;
        {
            let view = self.git_view.as_ref().map(|view| view(&*git));
            let seen: &dyn Git = view.as_deref().unwrap_or(&*git);
            run(seen, &verifiers);
        }
        drop(verifiers);
        drop(git);
        root.remove().map_err(CaseGitError::Left)
    }
}

/// The case set of a command, checked and listed.
pub(crate) struct CaseSet {
    pub(crate) dirs: CaseDirs,
    pub(crate) cases: TomlCases,
    /// The ids to build, ascending.
    ids: Vec<CaseId>,
}

/// The rule a refused case set breaks: the key and the adapter's fixed
/// text, never the entry it names.
fn set_rule(error: CasesError) -> String {
    match error {
        CasesError::Invalid { key, detail, .. } | CasesError::Storage { key, detail, .. } => {
            format!("is refused as a case set: {key}: {detail}")
        }
        CasesError::UnknownId(_)
        | CasesError::Stale(_)
        | CasesError::AlreadyBuilt(_)
        | CasesError::NotBuilt(_)
        | CasesError::AlreadyProbed(_) => String::from("is refused as a case set"),
    }
}

/// Checks both directories, takes the lock of the out directory and lists
/// the case set, or its one case `only`.
pub(crate) fn case_set(
    project: &Project,
    config: &Config,
    cases: &Path,
    out: &Path,
    only: Option<&CaseId>,
) -> Result<CaseSet, DirRefused> {
    let own: [(&Path, &'static str); 3] = [
        (&config.work, "the program's work directory"),
        (&config.store_root, "the run store"),
        (&config.images.root, "the image store"),
    ];
    let dirs = project.open_dirs(cases, out, &own)?;
    let refused = |error| DirRefused {
        flag: CASES,
        why: set_rule(error),
    };
    let cases = TomlCases::open(&dirs.cases).map_err(refused)?;
    let mut ids = cases.ids().map_err(refused)?;
    if let Some(only) = only {
        ids.retain(|id| id == only);
        if ids.is_empty() {
            return Err(DirRefused {
                flag: CASE,
                why: String::from("names no case of the set"),
            });
        }
    }
    Ok(CaseSet { dirs, cases, ids })
}

/// Tells a refused directory or case set.
pub(crate) fn dir_refused(log: &Log, refused: DirRefused) -> u8 {
    let DirRefused { flag, why } = refused;
    let fields = [("flag", flag.into()), ("error", why.into())];
    log.event(Level::Error, "case.refused", fields);
    EXIT_CONFIG
}

/// Runs `boneli case build` with the sandbox adapters `adapters` and the
/// wiring `seams`.
pub fn with(
    args: &CaseBuildArgs<'_>,
    adapters: &[Adapter],
    seams: Seams,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let config = match config::load(args.config) {
        Ok(config) => config,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(args.config)), ("error", problem.into())];
                log.event(Level::Error, "config.error", fields);
            }
            return EXIT_CONFIG;
        }
    };
    let project = match Project::of_this_program(&seams.git) {
        Ok(project) => project,
        Err(why) => return start_failed(log, why),
    };
    let set = match case_set(&project, &config, args.cases, args.out, args.case) {
        Ok(set) => set,
        Err(e) => return dir_refused(log, e),
    };
    let repositories = match project.repositories(&set.dirs, &config.work) {
        Ok(repositories) => repositories,
        Err(why) => return start_failed(log, why),
    };
    let store = match FsStore::open(&config.store_root) {
        Ok(store) => store,
        Err(e) => return start_failed(log, format!("store.root: {e}")),
    };
    let adapters = match CaseAdapters::open(&config, adapters, seams, log) {
        Ok(adapters) => adapters,
        Err(why) => return start_failed(log, why),
    };
    let code = adapters.on_rig_ports(&store, |rigs| {
        let ports = BuildPorts {
            cases: &set.cases,
            repository: &|url| repositories.check(url),
            gits: &adapters,
            rigs,
        };
        case_build(&ports, &set.ids, &set.dirs.out, out, log)
    });
    // Before the exit code is given: what stays in the work directory is
    // something left behind.
    if adapters.close() { code } else { EXIT_FAILED }
}

#[cfg(test)]
mod tests;
