//! The sandbox adapters compiled into this program and the choice between
//! them (ADR-054; ADR-093, D6): by configuration alone, logged before any
//! work, and never a second one when the first cannot be built.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::{
    Command, ExecResult, LayerRef, Limits, RelativePath, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, WorkspaceExport,
};
use boneli_json::{Object, Value};
use boneli_sandbox_linux::{LayerDisk, LinuxSandbox, LinuxSandboxConfig, Rootfs};
use boneli_sys::Parent;

use crate::cgroup;
use crate::config::SandboxChoice;
use crate::log::{Level, Log};

/// The adapter of a configuration that names none (ADR-054, D2).
pub const DEFAULT_ADAPTER: &str = "linux";

/// The longest adapter name.
const MAX_NAME_BYTES: usize = 31;

/// What a constructor gets.
pub struct Inputs<'a> {
    /// The keys of `[sandbox]`.
    pub keys: &'a SandboxChoice,
    /// A directory of the adapter's own, which it makes.
    pub root: PathBuf,
    /// This process's own cgroup, or why it is not known.
    pub cgroup: Result<PathBuf, String>,
    /// Where root filesystems come from.
    pub rootfs: Box<dyn Rootfs>,
    /// The log; what the adapter was allowed to overlook goes there.
    pub log: &'a Log,
    /// Where the adapter keeps its sealed layers' disk, as it last told it.
    pub disk: DiskCell,
}

/// The sealed layers' disk as the adapter last told it (ADR-073): after
/// its construction, every seal and every release. `None` for an adapter
/// that does not tell it.
pub type DiskCell = Arc<Mutex<Option<LayerDisk>>>;

/// What `cell` holds.
pub fn disk_now(cell: &DiskCell) -> Option<LayerDisk> {
    *cell.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Builds an adapter, its checks of the host included, or says why not.
pub type Construct = fn(Inputs<'_>) -> Result<Box<dyn Sandbox>, String>;

/// An adapter compiled in: its name in `sandbox.adapter` and its
/// constructor.
pub type Adapter = (&'static str, Construct);

/// Every adapter compiled in.
pub const ADAPTERS: &[Adapter] = &[(DEFAULT_ADAPTER, construct_linux)];

/// The adapter `name` selects from `adapters`; absent is
/// [`DEFAULT_ADAPTER`]. Nothing is trimmed, folded or guessed: a name that
/// only looks like one of ours is refused (ADR-054, D2).
pub fn select(name: Option<&str>, adapters: &[Adapter]) -> Result<Adapter, String> {
    let wanted = name.unwrap_or(DEFAULT_ADAPTER);
    if let Some(adapter) = adapters.iter().find(|(n, _)| *n == wanted) {
        return Ok(*adapter);
    }
    let compiled: Vec<_> = adapters.iter().map(|(n, _)| *n).collect();
    // Escaped to ASCII, so that a look-alike letter shows.
    let shown: String = wanted
        .chars()
        .take(2 * MAX_NAME_BYTES)
        .flat_map(char::escape_default)
        .collect();
    let why = if is_name(wanted) {
        "is not compiled into this program"
    } else {
        "is no adapter name ([a-z][a-z0-9-]{0,30})"
    };
    Err(format!(
        "sandbox.adapter \"{shown}\" {why}; compiled in: {}",
        compiled.join(", ")
    ))
}

fn is_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The Linux adapter below this process's own cgroup, which becomes the
/// pods' parent (ADR-042, D3).
fn construct_linux(inputs: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
    let keys = &inputs.keys.linux;
    let cgroup = inputs.cgroup?;
    // Before anything moves.
    cgroup::alone_in(&cgroup, std::process::id())?;
    let parent = Parent::vacate_and_delegate(&cgroup)
        .map_err(|e| format!("the pods' parent cgroup {}: {e}", cgroup.display()))?;
    let sandbox = LinuxSandbox::new(LinuxSandboxConfig {
        parent,
        root: inputs.root,
        rootfs: inputs.rootfs,
        host: keys.overrides,
        shim: keys.shim.clone(),
        layer_disk_budget: keys.layer_disk_budget,
        total_layer_disk_budget: keys.total_layer_disk_budget,
    })
    .map_err(|e| e.to_string())?;
    for overridden in sandbox.overridden() {
        let fields = [
            ("adapter", DEFAULT_ADAPTER.into()),
            ("detail", overridden.to_string().into()),
        ];
        inputs.log.event(Level::Warn, "sandbox.overridden", fields);
    }
    Ok(Box::new(LoggedLayers::new(
        sandbox,
        LinuxSandbox::layer_disk,
        inputs.log.clone(),
        inputs.disk,
    )))
}

/// A sandbox whose sealed layers' disk is logged and kept in a
/// [`DiskCell`] after its construction, after every seal, failed ones
/// included, after every release and at its end (ADR-073).
struct LoggedLayers<S: Sandbox, D: Fn(&S) -> LayerDisk> {
    inner: S,
    disk: D,
    log: Log,
    cell: DiskCell,
}

impl<S: Sandbox, D: Fn(&S) -> LayerDisk> LoggedLayers<S, D> {
    fn new(inner: S, disk: D, log: Log, cell: DiskCell) -> LoggedLayers<S, D> {
        let logged = LoggedLayers {
            inner,
            disk,
            log,
            cell,
        };
        logged.report("start");
        logged
    }

    fn report(&self, at: &str) {
        let now = (self.disk)(&self.inner);
        *self.cell.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
        let LayerDisk {
            budget,
            kept,
            sealing,
            removing,
        } = now;
        let mut disk = Object::new();
        disk.insert("budget", budget);
        disk.insert("kept", kept);
        disk.insert("sealing", sealing);
        disk.insert("removing", removing);
        let fields = [("at", at.into()), ("bytes", Value::Object(disk))];
        self.log.event(Level::Info, "sandbox.layer_disk", fields);
    }
}

impl<S: Sandbox, D: Fn(&S) -> LayerDisk> Drop for LoggedLayers<S, D> {
    fn drop(&mut self) {
        self.report("end");
    }
}

impl<S: Sandbox, D: Fn(&S) -> LayerDisk> Sandbox for LoggedLayers<S, D> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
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

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        let sealed = self.inner.seal(id, paths);
        self.report("seal");
        sealed
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        let released = self.inner.release(layer);
        self.report("release");
        released
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.inner.destroy(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::tests::{Lines, text};
    use boneli_memory::MemorySandbox;

    fn never(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
        panic!("constructed")
    }

    const TWO: &[Adapter] = &[("linux", never), ("other", never)];

    fn refused(name: &str) -> String {
        match select(Some(name), TWO) {
            Err(why) => why,
            Ok((got, _)) => panic!("{name:?} selected {got}"),
        }
    }

    #[test]
    fn absent_adapter_selects_linux() {
        assert_eq!(select(None, TWO).expect("the default").0, "linux");
        assert_eq!(select(Some("linux"), TWO).expect("by name").0, "linux");
        assert_eq!(select(Some("other"), TWO).expect("by name").0, "other");
        assert_eq!(select(None, ADAPTERS).expect("the default").0, "linux");
        // Not the first of the table, the named default.
        assert!(select(None, &[("other", never)]).is_err());
    }

    #[test]
    fn adapter_name_length_bounds() {
        for name in ["k", &"a".repeat(31), "a-1"] {
            let why = refused(name);
            assert!(why.contains("is not compiled into"), "{why}");
            assert!(why.contains("compiled in: linux, other"), "{why}");
            assert!(why.contains("sandbox.adapter"), "{why}");
            assert!(why.contains(name), "{why}");
        }
        for name in ["", &"a".repeat(32)] {
            assert!(refused(name).contains("is no adapter name"));
        }
        assert!(refused(&"a".repeat(1 << 20)).len() < 300);
    }

    /// An integer and an array are the configuration's `wrong_type`.
    #[test]
    fn lookalike_adapter_names_are_unknown() {
        for name in [
            "Linux",
            "LINUX",
            " linux",
            "linux ",
            "linux\n",
            "linux\0",
            "linux\u{200b}",
            "linu\u{445}",
            "\u{ff4c}\u{ff49}\u{ff4e}\u{ff55}\u{ff58}",
            "-linux",
            "1linux",
            "lin_ux",
        ] {
            let why = refused(name);
            assert!(why.contains("is no adapter name"), "{why}");
            assert!(why.is_ascii() && !why.contains('\n'), "{why}");
        }
        assert!(refused("linu\u{445}").contains("linu\\u{445}"));
    }

    /// The wrapper is the sandbox it wraps, and reports its layers' disk at
    /// the start, at every seal and at the end.
    #[test]
    fn layer_disk_is_logged_at_every_seal() {
        let (log, lines) = Lines::log();
        let disk = |_: &MemorySandbox| LayerDisk {
            budget: 4,
            kept: 3,
            sealing: 2,
            removing: 1,
        };
        let cell = DiskCell::default();
        let sandbox =
            LoggedLayers::new(MemorySandbox::new(Vec::new()), disk, log, Arc::clone(&cell));
        let unknown = SandboxId::new(String::from("none"));
        assert!(sandbox.seal(&unknown, &[]).is_err());
        assert!(
            sandbox
                .release(&LayerRef::new(String::from("none")))
                .is_err()
        );
        assert!(sandbox.destroy(&unknown).is_err());
        assert_eq!(disk_now(&cell), Some(disk(&MemorySandbox::new(Vec::new()))));
        drop(sandbox);
        let objects = lines.objects();
        let at: Vec<_> = objects.iter().map(|o| text(o, "at")).collect();
        assert_eq!(at, ["start", "seal", "release", "end"]);
        let bytes = objects[0].get("bytes").expect("bytes");
        assert_eq!(
            boneli_json::to_string(bytes).expect("JSON"),
            r#"{"budget":4,"kept":3,"sealing":2,"removing":1}"#
        );
    }
}
