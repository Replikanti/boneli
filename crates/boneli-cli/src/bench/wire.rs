//! The real adapters of `boneli bench` (ADR-119, D4 to D8), in the style of
//! [`crate::case_build::wire`].
//!
//! - **Before anything is made**, in this order, each refusal ending the
//!   command with 2: the configuration; the round file; for a round that is
//!   paid for, `[agent.claude_code]`, the playbooks, the token and the
//!   agent's program against its pin; the round's limit against one case;
//!   the rules of `--cases` and `--out` and the lock of the latter; each
//!   case, with its repository. Then the start every sandbox command makes
//!   and the run's directory.
//! - **A dry run** reads neither the token, the playbooks nor the program,
//!   and makes no agent that could ask for them.
//! - The adapters are `boneli case build`'s ([`CaseAdapters`]). The run
//!   store of the configuration is never opened: each agent's runs are in
//!   the run's own directory ([`super::store`]).
//! - The `git_view` of [`Seams`] is not applied: a case's root outlives the
//!   call that opened it, which a borrowed view cannot.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use boneli_agent_claude_code::{Access, BinaryLayer, BinarySpec, Pin, Playbooks, prepare_binary};
use boneli_app::{
    CaseView, Evidence, FaultOrigin, Git, ImageRef, ImageStore as _, RepoUrl, RigFailure, Sandbox,
};
use boneli_oci::OciImageStore;
use boneli_replica_toml::{AgentExtra, LoadPolicy};

use super::agent::{CasePod, MeasuredHost, MeasuredJobs, MeasuredPorts};
use super::git::{CaseRoot, CaseRoots};
use super::round_file::{self, RoundFile};
use super::store::{RoundDir, RoundStores};
use super::{BenchPlan, BenchPorts, admitted, bench, limit_problem};
use crate::case_build::wire::{CaseAdapters, OwnRoot, case_set, dir_refused};
use crate::case_dirs::Project;
use crate::config::{self, ClaudeCode, Config};
use crate::debug::wire::{ClaudeJobAgents, start_failed};
use crate::debug::{JobAgents, Verifiers};
use crate::ids::Shared;
use crate::log::{self, Level, Log};
use crate::sandbox::{ADAPTERS, Adapter};
use crate::wire::{
    Refused, SandboxView, Seams, access, binary_bytes, data_environment, host_platform, refused,
};
use crate::{EXIT_CONFIG, EXIT_FAILED, playbooks};

/// What `bench` takes.
#[derive(Clone, Copy, Debug)]
pub struct BenchArgs<'a> {
    /// `--config`.
    pub config: &'a Path,
    /// `--cases`.
    pub cases: &'a Path,
    /// `--round`.
    pub round: &'a Path,
    /// `--out`.
    pub out: &'a Path,
    /// `--dry-run`.
    pub dry_run: bool,
}

/// Runs `boneli bench` and gives its exit code.
pub fn command(args: &BenchArgs<'_>, out: &mut dyn Write, log: &Log) -> u8 {
    match Seams::production() {
        Ok(seams) => with(args, ADAPTERS, seams, out, log),
        Err(why) => start_failed(log, why),
    }
}

/// What a paid round needs and a dry run never reads.
struct Paid {
    claude: ClaudeCode,
    playbooks: Playbooks,
    access: Access,
}

/// Reads it. The round's model takes the place of the configuration's.
fn paid(config: &Config, file: &Path, round: &RoundFile, pin: &Pin) -> Result<Paid, Refused> {
    let mut claude = config.claude_code.clone().ok_or_else(|| {
        let why =
            "agent.claude_code is missing: a round needs the agent's keys; --dry-run does not";
        refused("config.error", file, vec![String::from(why)])
    })?;
    claude.model.clone_from(&round.model);
    let playbooks = playbooks::load(&claude.playbooks)
        .map_err(|e| refused("playbooks.error", &claude.playbooks, e.problems))?
        .agent;
    let access = access(&claude)?;
    // Read once now, so that a wrong file ends the command before the
    // calibration's hours, and again when the layer is sealed: the program
    // is not held in between.
    binary_bytes(&Cell::new(false), &claude.binary, pin)
        .map_err(|e| refused("config.error", file, vec![e]))?;
    Ok(Paid {
        claude,
        playbooks,
        access,
    })
}

/// What was read before anything is made.
struct Inputs {
    config: Config,
    round: RoundFile,
    paid: Option<Paid>,
}

fn inputs(args: &BenchArgs<'_>, pin: &Pin) -> Result<Inputs, Refused> {
    let config =
        config::load(args.config).map_err(|e| refused("config.error", args.config, e.problems))?;
    let round = round_file::load(args.round).map_err(|e| refused("round.error", args.round, e))?;
    let paid = match args.dry_run {
        true => None,
        false => Some(paid(&config, args.config, &round, pin)?),
    };
    let job_cap = config
        .claude_code
        .as_ref()
        .map(|c| c.max_job_cost_micro_usd);
    match limit_problem(&round, job_cap) {
        Some(why) => Err(refused("round.error", args.round, vec![why])),
        None => Ok(Inputs {
            config,
            round,
            paid,
        }),
    }
}

/// A case's root on the real adapters.
struct Root(OwnRoot);

impl CaseRoot for Root {
    fn git(&self) -> &dyn Git {
        &*self.0.git
    }

    fn verifiers(&self) -> &dyn Verifiers {
        &self.0.verifiers
    }

    fn remove(&self) -> Result<(), String> {
        self.0.root.remove()
    }
}

/// Makes each case's root on the adapters of a command.
pub struct OwnRoots<'a>(pub &'a CaseAdapters);

impl CaseRoots for OwnRoots<'_> {
    fn open(&self) -> Result<Rc<dyn CaseRoot>, String> {
        Ok(Rc::new(Root(self.0.own_root()?)))
    }
}

/// What the measured cases' pods take from the images and the agent's
/// program: its layer is sealed once, on the first measured case's image,
/// and serves every case (ADR-053: the program is static, and the layer
/// holds nothing of the image it was sealed on).
pub struct ClaudeHost<'a> {
    images: &'a OciImageStore,
    sandbox: &'a dyn Sandbox,
    platform: &'a str,
    user: u32,
    binary: &'a Path,
    pin: &'a Pin,
    layer: RefCell<Option<BinaryLayer>>,
}

impl ClaudeHost<'_> {
    fn pod(&self, view: &CaseView) -> Result<CasePod, String> {
        let loaded = boneli_replica_toml::load(view.replica(), &LoadPolicy::default())
            .map_err(|e| format!("the replica's configuration: {e}"))?;
        let first = loaded
            .containers
            .first()
            .ok_or("the replica has no container")?;
        let image = ImageRef {
            name: first.image.clone(),
            digest: first.digest.clone(),
            platform: self.platform.to_owned(),
            origin: loaded.origin,
        };
        let at_image = |e: boneli_app::ImageError| format!("the first container's image: {e}");
        let rootfs = self.images.pull(&image).map_err(at_image)?.rootfs;
        let env = self.images.config(&rootfs).map_err(at_image)?.env;
        let sealed = self.layer.borrow().clone();
        let binary = match sealed {
            Some(binary) => binary,
            None => {
                let bytes = binary_bytes(&Cell::new(false), self.binary, self.pin)?;
                let spec = BinarySpec {
                    rootfs,
                    user: self.user,
                };
                let binary = prepare_binary(self.sandbox, &spec, bytes, self.pin)
                    .map_err(|e| format!("sealing the agent's program: {e}"))?;
                *self.layer.borrow_mut() = Some(binary.clone());
                binary
            }
        };
        Ok(CasePod {
            first: first.name.clone(),
            image_env: data_environment(&env, &[]),
            binary,
        })
    }

    /// Releases the program's layer. `false` when it stays, which is
    /// logged.
    fn end(&self, log: &Log) -> bool {
        let Some(binary) = self.layer.borrow_mut().take() else {
            return true;
        };
        match self.sandbox.release(&binary.layer) {
            Ok(()) => true,
            Err(e) => {
                let why = format!("releasing the program's layer: {e}");
                log.event(Level::Error, "run.cleanup_failed", [("error", why.into())]);
                false
            }
        }
    }
}

impl MeasuredHost for ClaudeHost<'_> {
    fn case_pod(&self, view: &CaseView) -> Result<CasePod, RigFailure> {
        self.pod(view).map_err(|detail| RigFailure {
            detail,
            origin: FaultOrigin::Host,
        })
    }
}

/// The Claude Code adapter of each job of a round.
struct ClaudeJobs<'a> {
    sandbox: &'a dyn Sandbox,
    paid: &'a Paid,
}

impl ClaudeJobs<'_> {
    fn adapter<'s>(&'s self, git: &'s dyn Git, evidence: &'s dyn Evidence) -> ClaudeJobAgents<'s> {
        ClaudeJobAgents {
            git,
            sandbox: self.sandbox,
            evidence,
            access: &self.paid.access,
            playbooks: &self.paid.playbooks,
            claude: &self.paid.claude,
            one_model: true,
        }
    }
}

impl MeasuredJobs for ClaudeJobs<'_> {
    fn agents<'s>(
        &'s self,
        git: &'s dyn Git,
        evidence: &'s dyn Evidence,
    ) -> Box<dyn JobAgents + 's> {
        Box::new(self.adapter(git, evidence))
    }
}

/// Runs `boneli bench` with the sandbox adapters `adapters` and the wiring
/// `seams`.
pub fn with(
    args: &BenchArgs<'_>,
    adapters: &[Adapter],
    mut seams: Seams,
    out: &mut dyn Write,
    log: &Log,
) -> u8 {
    let platform = match host_platform() {
        Ok(platform) => platform,
        Err(why) => return start_failed(log, why),
    };
    let pin = seams.pin;
    let inputs = match inputs(args, &pin) {
        Ok(inputs) => inputs,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(&e.file)), ("error", problem.into())];
                log.event(Level::Error, e.event, fields);
            }
            return EXIT_CONFIG;
        }
    };
    let config = &inputs.config;
    let project = match Project::of_this_program(&seams.git) {
        Ok(project) => project,
        Err(why) => return start_failed(log, why),
    };
    let set = match case_set(&project, config, args.cases, args.out, None) {
        Ok(set) => set,
        Err(e) => return dir_refused(log, e),
    };
    let repositories = match project.repositories(&set.dirs, &config.work) {
        Ok(repositories) => repositories,
        Err(why) => return start_failed(log, why),
    };
    let repository = |url: &RepoUrl| repositories.check(url);
    let Some(ids) = admitted(&set.cases, &repository, log, out) else {
        return EXIT_CONFIG;
    };
    let extra: AgentExtra = seams.extra;
    let sandbox_view: Option<SandboxView> = seams.sandbox_view.take();
    let on = match CaseAdapters::open(config, adapters, seams, log) {
        Ok(on) => on,
        Err(why) => return start_failed(log, why),
    };
    let stores = match RoundDir::create(&set.dirs.out, &inputs.round.bytes) {
        Ok(stores) => stores,
        Err(e) => return start_failed(log, format!("the run's directory in --out: {e}")),
    };
    let plan = BenchPlan {
        file: &inputs.round,
        job_cap: config
            .claude_code
            .as_ref()
            .map(|c| c.max_job_cost_micro_usd),
        dry_run: args.dry_run,
        program: inputs
            .paid
            .as_ref()
            .map(|_| format!("claude {} {}", pin.version, pin.platform)),
    };
    let code = {
        let view = sandbox_view.as_ref().map(|view| view(&*on.sandbox));
        let sandbox: &dyn Sandbox = view.as_deref().unwrap_or(&*on.sandbox);
        let agent = inputs.paid.as_ref().map(|paid| {
            let host = ClaudeHost {
                images: &on.images,
                sandbox,
                platform,
                user: config.replica_user,
                binary: &paid.claude.binary,
                pin: &pin,
                layer: RefCell::new(None),
            };
            (host, ClaudeJobs { sandbox, paid })
        });
        let measured = agent.as_ref().map(|(host, jobs)| {
            let pods = on.agent_pods();
            MeasuredPorts {
                jobs,
                host,
                pods,
                pod_ids: Rc::new(Shared(Arc::clone(&on.ids))),
                extra,
            }
        });
        let code = with_ports(&on, &set.cases, &repository, &stores, measured, |ports| {
            bench(ports, &plan, ids, out)
        });
        let ended = agent.as_ref().is_none_or(|(host, _)| host.end(log));
        if ended { code } else { EXIT_FAILED }
    };
    // Before the exit code is given: what stays in the work directory is
    // something left behind.
    if on.close() { code } else { EXIT_FAILED }
}

/// Hands `run` the ports of a round on the adapters `on`: the one wiring of
/// the command and of its host tests.
pub fn with_ports<T>(
    on: &CaseAdapters,
    cases: &dyn boneli_app::Cases,
    repository: &crate::case_build::RepoCheck<'_>,
    stores: &dyn RoundStores,
    measured: Option<MeasuredPorts<'_>>,
    run: impl FnOnce(&BenchPorts<'_>) -> T,
) -> T {
    on.on_sessions(|sessions| {
        run(&BenchPorts {
            cases,
            repository,
            roots: &OwnRoots(on),
            stores,
            replica: &*on.replicas,
            sessions,
            clock: &on.clock,
            ids: &*on.ids,
            log: &on.log,
            measured,
        })
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use boneli_agent_claude_code::{JobKind, JobPod, JobPods};
    use boneli_app::{Broker, LayerRef, SandboxId, WorkspaceBytes};
    use boneli_https::Sha256;
    use boneli_memory::{MemoryEvidence, MemoryGit, MemorySandbox};

    use super::*;
    use crate::debug::agent::JobSession;
    use crate::images::tests::config_text;
    use crate::work::tests::Scratch;

    const ROUND: &str = "format = 1\nlabel = \"x\"\nmodel = \"claude-x-1\"\ncutoff = \"none\"\n\
                         [budget]\ncost_micro_usd = 100000\nduration_ms = 1000\n\
                         max_round_cost_micro_usd = 150000\n";

    fn write(scratch: &Scratch, name: &str, text: &str) -> std::path::PathBuf {
        let path = scratch.path().join(name);
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    /// `[agent.claude_code]` with its model `haiku`, the files at these
    /// paths.
    fn agent_keys(binary: &Path, token: &Path, playbooks: &Path) -> String {
        let mut keys = format!(
            "[agent.claude_code]\nbinary = \"{}\"\ntoken_file = \"{}\"\nplaybooks = \"{}\"\n\
             model = \"haiku\"\nmax_turns = 1\nmax_job_cost_micro_usd = 50000\n",
            binary.display(),
            token.display(),
            playbooks.display()
        );
        for job in ["triage", "reproduction", "root_cause", "fix"] {
            keys +=
                &format!("[agent.claude_code.limits.{job}]\nwall_ms = 1000\noutput_bytes = 1000\n");
        }
        keys
    }

    /// Pods no job opens.
    struct NoPods;

    impl JobPods for NoPods {
        fn open(
            &self,
            _: JobKind,
            _: WorkspaceBytes,
            _: &[LayerRef],
            _: Broker,
        ) -> Result<JobPod, String> {
            Err(String::from("no pods"))
        }

        fn close(&self, _: &SandboxId) -> Result<(), String> {
            Err(String::from("no pods"))
        }
    }

    /// A round compares models: its jobs run on the round file's, not on
    /// the configuration's, and claude keeps to it.
    #[test]
    fn a_round_runs_on_its_own_model_alone() {
        let scratch = Scratch::new();
        let program = b"#!/bin/sh\n";
        let pin = Pin {
            version: "test",
            platform: "linux-x64",
            size: 10,
            sha256: Sha256::digest(program),
        };
        let binary = write(&scratch, "claude", "#!/bin/sh\n");
        let token = write(&scratch, "token", &"invented-".repeat(5));
        let books = crate::playbooks::tests::four();
        let text = config_text(&scratch, &agent_keys(&binary, &token, books.path()));
        let config = write(&scratch, "boneli.toml", &text);
        let round = write(&scratch, "round.toml", ROUND);
        let args = BenchArgs {
            config: &config,
            cases: scratch.path(),
            round: &round,
            out: scratch.path(),
            dry_run: false,
        };
        let read = inputs(&args, &pin).unwrap_or_else(|e| panic!("{}: {:?}", e.event, e.problems));
        let configured = read.config.claude_code.expect("the agent's keys");
        assert_eq!(configured.model, "haiku");
        let jobs = ClaudeJobs {
            paid: &read.paid.expect("a paid round's files"),
            sandbox: &MemorySandbox::new(Vec::new()),
        };
        let git = MemoryGit::new(Vec::new());
        let evidence = MemoryEvidence::new();
        let session = JobSession {
            pods: Rc::new(NoPods),
            binary: &BinaryLayer {
                layer: LayerRef::new(String::from("claude")),
                program: String::from("/claude"),
            },
            egress_socket: "/s/1",
            repo: &RepoUrl::new(String::from("https://example.com/r.git")),
        };
        let config = jobs.adapter(&git, &evidence).config(session);
        assert_eq!(config.model, "claude-x-1");
        assert!(config.one_model);
    }

    /// The plan's edge case: a dry run asks for no `[agent.claude_code]`,
    /// and where it is there reads its job cap alone: no playbook, no
    /// token and no program. A paid round is refused by each.
    #[test]
    fn dry_run_needs_no_secret() {
        let scratch = Scratch::new();
        let pin = Seams::production().expect("the wiring").pin;
        let round = write(&scratch, "round.toml", ROUND);
        let base = config_text(&scratch, "");
        let at = |name: &str| scratch.path().join(name);
        let agent = agent_keys(&at("no-claude"), &at("no-token"), &at("no-playbooks"));
        for (text, cap, event) in [
            (base.clone(), None, "config.error"),
            (format!("{base}{agent}"), Some(50_000), "playbooks.error"),
        ] {
            let config = write(&scratch, "boneli.toml", &text);
            let args = |dry_run| BenchArgs {
                config: &config,
                cases: scratch.path(),
                round: &round,
                out: scratch.path(),
                dry_run,
            };
            let read = inputs(&args(true), &pin).unwrap_or_else(|e| panic!("{:?}", e.problems));
            assert!(read.paid.is_none(), "a dry run read the agent's files");
            let job_cap = read.config.claude_code.map(|c| c.max_job_cost_micro_usd);
            assert_eq!(job_cap, cap);
            match inputs(&args(false), &pin) {
                Ok(_) => panic!("a paid round without its files"),
                Err(e) => assert_eq!(e.event, event, "{:?}", e.problems),
            }
        }
    }
}
