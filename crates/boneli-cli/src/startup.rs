//! What every command that uses a sandbox starts with (ADR-093, D6): the
//! choice of the adapter, the rules of the egress program, the image policy
//! with the files it names (ADR-110), this process's directory after the
//! sweep, the image store, and the adapter itself.

use std::sync::Arc;

use boneli_app::{CatalogueImage, Sandbox};
use boneli_json::Value;
use boneli_oci::OciImageStore;
use boneli_replica_toml::LoadPolicy;
use boneli_sandbox_linux::check_program;

use crate::cgroup;
use crate::config::{Asked, Config, ImagePolicy};
use crate::images::{self, ImageDial, OciRootfs};
use crate::log::{Level, Log};
use crate::sandbox::{self, Adapter, DiskCell, Inputs};
use crate::tls::KexRouter;
use crate::work::WorkDir;

/// The adapters of one process. The order of the fields is the order they
/// end in: the sandbox before the images its pods run on, and the directory
/// both write below last.
pub struct Runtime {
    /// The selected adapter.
    pub sandbox: Box<dyn Sandbox>,
    /// The image store.
    pub images: Arc<OciImageStore>,
    /// The dial for every other HTTPS client.
    pub dial: KexRouter,
    /// This process's directory.
    pub work: WorkDir,
    /// The selected adapter's name.
    pub adapter: &'static str,
    /// The sealed layers' disk, as the adapter last told it.
    pub disk: DiskCell,
}

/// Starts with the adapter `config` selects from `adapters`. Any failure is
/// the whole start's: the selected adapter is built once, and no other is
/// tried in its place (ADR-054, D2).
pub fn start(config: &Config, adapters: &[Adapter], log: &Log) -> Result<Runtime, String> {
    start_over(config, adapters, None, log)
}

/// [`start`], with the image store's connections over `images_dial` where a
/// test gives one.
pub(crate) fn start_over(
    config: &Config,
    adapters: &[Adapter],
    images_dial: Option<ImageDial>,
    log: &Log,
) -> Result<Runtime, String> {
    let (adapter, construct) = sandbox::select(config.sandbox.adapter.as_deref(), adapters)?;
    log.event(
        Level::Info,
        "sandbox.selected",
        [("adapter", adapter.into())],
    );
    // Before anything is made: every session starts this program as this
    // user, outside the sandbox, and it decides what a pod may reach.
    check_program(&config.egress.binary).map_err(|e| format!("egress.binary: {e}"))?;
    // Before anything is made too: what cannot be checked as the file says
    // is not pulled at all.
    let agent = config.replica_agent.as_ref().map(LoadPolicy::images);
    let signatures = config.images.policy.build(config.trust.as_ref(), agent)?;
    log_policy(&config.images.policy, agent, log);
    let cgroup = cgroup::own();
    let work =
        WorkDir::open(&config.work, cgroup.as_deref().ok(), log).map_err(|e| e.to_string())?;
    let dial = KexRouter::new(&config.tls, log)?;
    let images_dial = images_dial.unwrap_or_else(|| Box::new(dial.clone()));
    let images = images::open(config, signatures, images_dial)?;
    let disk = DiskCell::default();
    let sandbox = construct(Inputs {
        keys: &config.sandbox,
        root: work.sandbox_root(),
        cgroup,
        rootfs: Box::new(OciRootfs(Arc::clone(&images))),
        log,
        disk: Arc::clone(&disk),
    })
    .map_err(|e| format!("the sandbox adapter {adapter}: {e}"))?;
    Ok(Runtime {
        sandbox,
        images,
        dial,
        work,
        adapter,
        disk,
    })
}

/// Says which policy holds, so a log shows that no signature was asked for
/// and an operator who thinks otherwise can see it, and which agent images
/// are pinned: with `[replica.agent]` those are the only ones an agent's
/// pull may name (ADR-112, D3).
fn log_policy(policy: &ImagePolicy, agent: Option<&[CatalogueImage]>, log: &Log) {
    let names = |names: Vec<String>| Value::Array(names.into_iter().map(Value::from).collect());
    let default = match policy.default {
        Asked::Off => "off",
        Asked::Required(_) => "required",
    };
    let (required, off) = policy.counts();
    let count = |n: usize| Value::from(u64::try_from(n).unwrap_or(u64::MAX));
    log.event(
        Level::Info,
        "images.policy",
        [
            (
                "registries",
                names(
                    policy
                        .registries
                        .iter()
                        .map(|r| r.name().to_owned())
                        .collect(),
                ),
            ),
            ("default_registry", policy.default_registry.name().into()),
            ("default", default.into()),
            ("required_rules", count(required)),
            ("off_rules", count(off)),
            (
                "agent_exemptions",
                names(
                    policy
                        .agent_exemptions
                        .iter()
                        .map(|e| format!("{}/{}", e.registry, e.scope.as_str()))
                        .collect(),
                ),
            ),
            (
                "agent_pins",
                names(agent.map_or_else(Vec::new, |images| policy.agent_pin_names(images))),
            ),
            ("pinned_agent_images_only", agent.is_some().into()),
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use boneli_memory::MemorySandbox;

    use crate::log::tests::{Lines, text};
    use crate::work::tests::Scratch;

    fn config(scratch: &Scratch, adapter: &str) -> Config {
        let dir = scratch.path().display();
        let text = format!(
            "work = \"{dir}/w\"\n[store]\nroot = \"{dir}/s\"\n[images]\nroot = \"{dir}/i\"\n\
             [sandbox]\n{adapter}\n[sandbox.linux]\nshim = \"{dir}/shim\"\n\
             [egress]\nbinary = \"{dir}/egress\"\n"
        );
        crate::config::parse(text.as_bytes()).expect("a configuration")
    }

    /// The program `config` names as the egress.
    fn egress(scratch: &Scratch) -> std::path::PathBuf {
        let path = scratch.path().join("egress");
        std::fs::write(&path, "#!/bin/sh\n").expect("write");
        chmod(&path, 0o755);
        path
    }

    fn chmod(path: &std::path::Path, mode: u32) {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(path, mode).expect("chmod");
    }

    /// The egress is the network boundary and runs as this user: one that
    /// is not there, or that someone else could replace, ends the start
    /// before anything is made.
    #[test]
    fn egress_binary_rules() {
        fn never(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
            panic!("constructed")
        }
        type Break = fn(&Scratch);
        let cases: [(&str, Break); 6] = [
            ("does not exist", |s| {
                std::fs::remove_file(s.path().join("egress")).expect("rm");
            }),
            ("writable by group or others", |s| {
                chmod(&s.path().join("egress"), 0o775);
            }),
            ("executable", |s| chmod(&s.path().join("egress"), 0o644)),
            ("symlink", |s| {
                let path = s.path().join("egress");
                std::fs::rename(&path, s.path().join("real")).expect("mv");
                std::os::unix::fs::symlink("real", &path).expect("ln");
            }),
            ("regular file", |s| {
                std::fs::remove_file(s.path().join("egress")).expect("rm");
                std::fs::create_dir(s.path().join("egress")).expect("mkdir");
            }),
            ("another user could", |s| chmod(s.path(), 0o777)),
        ];
        for (want, broken) in cases {
            let scratch = Scratch::new();
            egress(&scratch);
            broken(&scratch);
            let Err(why) = start(&config(&scratch, ""), &[("linux", never)], &Lines::log().0)
            else {
                panic!("{want}: started");
            };
            assert!(why.starts_with("egress.binary"), "{why}");
            assert!(why.contains(want), "{want}: {why}");
            for made in ["w", "i", "s"] {
                assert!(!scratch.path().join(made).exists(), "{want}: {made}");
            }
        }
    }

    /// The line comes first, also before what the sweep logs, and the
    /// directories are there when the constructor runs and gone after.
    #[test]
    fn startup_line_names_the_adapter() {
        fn memory(inputs: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
            assert!(inputs.root.parent().expect("a parent").is_dir());
            assert!(!inputs.root.exists());
            inputs.log.event(Level::Info, "constructed", []);
            Ok(Box::new(MemorySandbox::new(Vec::new())))
        }
        let scratch = Scratch::new();
        egress(&scratch);
        let (log, lines) = Lines::log();
        let work = scratch.path().join("w");
        boneli_private_dir::prepare_root(&work, &|_| Ok(())).expect("work");
        std::fs::write(work.join("note"), "x").expect("write");
        let runtime = start(&config(&scratch, ""), &[("linux", memory)], &log).expect("a start");
        assert_eq!(runtime.adapter, "linux");
        assert_eq!(
            lines.events(),
            [
                "sandbox.selected",
                "images.policy",
                "work.foreign_kept",
                "constructed"
            ]
        );
        assert_eq!(text(&lines.objects()[0], "adapter"), "linux");
        // Without a policy in the file the log says that nothing is asked.
        let policy = format!("{:?}", lines.objects()[1]);
        for said in ["\"default\"", "\"off\"", "docker.io/library/"] {
            assert!(policy.contains(said), "{policy}");
        }
        let dir = runtime.work.path().to_path_buf();
        drop(runtime);
        assert!(!dir.exists());
    }

    #[test]
    fn failed_constructor_never_falls_back() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn failing(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
            CALLS.fetch_add(1, Ordering::Relaxed);
            Err(String::from("no such host"))
        }
        fn other(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
            panic!("another adapter was tried")
        }
        let scratch = Scratch::new();
        egress(&scratch);
        let adapters = [
            ("other", other as _),
            ("linux", failing as _),
            ("b", other as _),
        ];
        let Err(why) = start(&config(&scratch, ""), &adapters, &Lines::log().0) else {
            panic!("started");
        };
        assert_eq!(why, "the sandbox adapter linux: no such host");
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }

    /// An adapter that is not there is refused before anything is made.
    #[test]
    fn unknown_adapter_makes_nothing() {
        let scratch = Scratch::new();
        let (log, lines) = Lines::log();
        let config = config(&scratch, "adapter = \"kubernetes\"");
        assert!(start(&config, sandbox::ADAPTERS, &log).is_err());
        assert!(lines.events().is_empty());
        assert_eq!(std::fs::read_dir(scratch.path()).expect("list").count(), 0);
    }
}
