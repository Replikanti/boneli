//! What every command that uses a sandbox starts with (ADR-093, D6): the
//! choice of the adapter, this process's directory with the sweep, the
//! image store, and the adapter itself.

use std::sync::Arc;

use boneli_app::Sandbox;
use boneli_oci::OciImageStore;

use crate::cgroup;
use crate::config::Config;
use crate::images::{self, OciRootfs};
use crate::log::{Level, Log};
use crate::sandbox::{self, Adapter, Inputs};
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
}

/// Starts with the adapter `config` selects from `adapters`. Any failure is
/// the whole start's: the selected adapter is built once, and no other is
/// tried in its place (ADR-054, D2).
pub fn start(config: &Config, adapters: &[Adapter], log: &Log) -> Result<Runtime, String> {
    let (adapter, construct) = sandbox::select(config.sandbox.adapter.as_deref(), adapters)?;
    log.event(
        Level::Info,
        "sandbox.selected",
        [("adapter", adapter.into())],
    );
    let cgroup = cgroup::own();
    let work =
        WorkDir::open(&config.work, cgroup.as_deref().ok(), log).map_err(|e| e.to_string())?;
    let dial = KexRouter::new(&config.tls, log)?;
    let images = images::open(config, dial.clone())?;
    let sandbox = construct(Inputs {
        keys: &config.sandbox,
        root: work.sandbox_root(),
        cgroup,
        rootfs: Box::new(OciRootfs(Arc::clone(&images))),
        log,
    })
    .map_err(|e| format!("the sandbox adapter {adapter}: {e}"))?;
    Ok(Runtime {
        sandbox,
        images,
        dial,
        work,
        adapter,
    })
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
        let (log, lines) = Lines::log();
        let work = scratch.path().join("w");
        boneli_private_dir::prepare_root(&work, &|_| Ok(())).expect("work");
        std::fs::write(work.join("note"), "x").expect("write");
        let runtime = start(&config(&scratch, ""), &[("linux", memory)], &log).expect("a start");
        assert_eq!(runtime.adapter, "linux");
        assert_eq!(
            lines.events(),
            ["sandbox.selected", "work.foreign_kept", "constructed"]
        );
        assert_eq!(text(&lines.objects()[0], "adapter"), "linux");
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
