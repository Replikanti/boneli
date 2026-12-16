//! [`LinuxSandbox`]: the `Sandbox` port on the runtime of `boneli-sys`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use boneli_app::{
    Broker, Command, ExecResult, LayerRef, Limits, Phase, RelativePath, Sandbox, SandboxError,
    SandboxId, SandboxSpec, ServiceRefusals, WorkspaceExport,
};
use boneli_sys::Parent;
use boneli_workspace::DEFAULT_MAX_NODES;

use crate::config::{
    HostOverrides, LinuxSandboxConfig, OpenError, Overridden, Rootfs, check_shim, create_root,
    require_no_swap, runner_cgroup, runner_uid,
};
use crate::faults::Faults;
use crate::layers::{LayerDisk, Layers, conflict, inodes, remove};
use crate::outcome::KILL_BOUND;
use crate::pod::{Builder, Leftover, Parts, Pod, ReadCaps, Refused, Torn, failed, host, lock};
use crate::preflight::{self, FAST_COMMIT_PROBES, Sources};
use crate::tree::{self, Caps, Workspace};

/// The `Sandbox` port on the Linux runtime: pods of containers in one
/// cgroup and one `lo`-only network namespace (ADR-042).
///
/// A pod whose processes take longer to die than `Cgroup::destroy` waits
/// (10 s) is `Failed` by its `destroy` and kept as it is; every later
/// `create`, `destroy` and `release` tries to end it again. Dropping the
/// adapter destroys every live pod, tries the kept ones until they are gone
/// or the kill bound (ADR-042, D8) has passed, and removes its root, sealed
/// layers included, unless one is still there.
///
/// `new` and every `create` run the host preflight (ADR-042, D9), and
/// [`LinuxSandbox::overridden`] says what its overrides let through.
///
/// The runner's process is the parent of every program, so nothing else in
/// it may reap with `waitpid(-1)` or ignore `SIGCHLD`. A pod at rest holds
/// 8 + 3n + 4s descriptors for n containers and s services, plus what its
/// leases hold, and one thread plus one per service; a running exec adds 6
/// descriptors and a thread. What a pod's workspace was created with stays
/// charged to the runner's memory (ADR-042, D4).
pub struct LinuxSandbox {
    parent: Parent,
    root: PathBuf,
    rootfs: Box<dyn Rootfs>,
    /// The overrides the preflight honours.
    host: HostOverrides,
    /// The shim bound into every container, checked by `new` (ADR-050).
    shim: Option<PathBuf>,
    /// The most disk one sealed layer may take, as the seal charges it
    /// (ADR-064).
    layer_disk_budget: u64,
    /// Where the preflight reads the host.
    pub(crate) sources: Sources,
    /// The runner's swap, if overridden at `new`, then what the last
    /// preflight let through.
    overridden: Mutex<Vec<Overridden>>,
    /// The prefix of every cgroup name of this adapter.
    prefix: String,
    /// The number of the next pod, starting at 1; never reused.
    next: AtomicU64,
    pods: Mutex<BTreeMap<SandboxId, Arc<Pod>>>,
    layers: Layers,
    /// Pods whose cgroup could not be removed yet.
    leftovers: Mutex<Vec<Leftover>>,
    pub(crate) faults: Faults,
}

impl fmt::Debug for LinuxSandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxSandbox")
            .field("parent", &self.parent)
            .field("root", &self.root)
            .field("host", &self.host)
            .field("shim", &self.shim)
            .field("overridden", &self.overridden())
            .field("layer_disk_budget", &self.layer_disk_budget)
            .field("layer_disk", &self.layers.disk())
            .finish_non_exhaustive()
    }
}

/// How often a drop looks whether a pod that was left has ended: often next
/// to the kill bound, and idle between two looks.
const LEFTOVER_POLL: Duration = Duration::from_millis(20);

/// A prefix no other adapter's cgroups below one parent have, also not those
/// a runner left behind that had this process id: the process id, the time
/// and a counter.
fn prefix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "boneli-{}-{now:x}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// The directories below the root: one for the pods, one for the layers.
fn pods_dir(root: &Path) -> PathBuf {
    root.join("pods")
}

fn layers_dir(root: &Path) -> PathBuf {
    root.join("layers")
}

impl LinuxSandbox {
    /// Runs the host preflight (ADR-042, D9), sets the runner's own swap
    /// limit to 0 (D4) and creates the root.
    pub fn new(config: LinuxSandboxConfig) -> Result<LinuxSandbox, OpenError> {
        LinuxSandbox::new_in(config, runner_cgroup(), Sources::host())
    }

    /// [`LinuxSandbox::new`] with the runner's own cgroup at `cgroup` and
    /// the host read from `sources`. A root on overlayfs gets one mark in
    /// its check, an empty file made and removed there, no sync, which
    /// proves its upper directory (ADR-049, D7).
    pub(crate) fn new_in(
        config: LinuxSandboxConfig,
        cgroup: Result<PathBuf, String>,
        sources: Sources,
    ) -> Result<LinuxSandbox, OpenError> {
        let host = preflight::check(&sources, config.host).map_err(OpenError::Host)?;
        let mut overridden: Vec<Overridden> =
            require_no_swap(cgroup, config.host)?.into_iter().collect();
        overridden.extend(host);
        if let Some(shim) = &config.shim {
            check_shim(shim, runner_uid()?)?;
        }
        let root = create_root(&config.root)?;
        for dir in [pods_dir(&root), layers_dir(&root)] {
            if let Err(source) = fs::DirBuilder::new().mode(0o700).create(&dir) {
                let _ = remove(&root);
                return Err(OpenError::Io { path: dir, source });
            }
        }
        // The root's file system, with probes: nothing has written there
        // yet (ADR-049). A stacked root: the file system of its upper or
        // lower directory (D7).
        match preflight::root_file_system(&sources, &root, config.host, FAST_COMMIT_PROBES) {
            Ok(found) => overridden.extend(found),
            Err(gap) => {
                let _ = remove(&root);
                return Err(OpenError::Host(vec![gap]));
            }
        }
        Ok(LinuxSandbox {
            parent: config.parent,
            layers: Layers::new(layers_dir(&root), config.total_layer_disk_budget),
            root,
            rootfs: config.rootfs,
            host: config.host,
            shim: config.shim,
            layer_disk_budget: config.layer_disk_budget,
            sources,
            overridden: Mutex::new(overridden),
            prefix: prefix(),
            next: AtomicU64::new(1),
            pods: Mutex::new(BTreeMap::new()),
            leftovers: Mutex::new(Vec::new()),
            faults: Faults::default(),
        })
    }

    /// The host requirements that do not hold and run under an override of
    /// the configuration, for the operator's log: the runner's swap as
    /// `new` found it, and the preflight's as the last `new` or `create`
    /// found them.
    pub fn overridden(&self) -> Vec<Overridden> {
        lock(&self.overridden).clone()
    }

    /// The disk charge of the live layer `layer` as its seal counted it
    /// (ADR-064, D4); `None` once it is released, and for a handle this
    /// adapter never issued.
    pub fn layer_charge(&self, layer: &LayerRef) -> Option<u64> {
        self.layers.charge(layer)
    }

    /// The total layer disk budget and what holds it, read at one moment
    /// (ADR-073, D5): the charges of the live layers, the grants of the
    /// seals in progress and the charges of directories not removed yet.
    /// Their sum is never more than the budget.
    pub fn layer_disk(&self) -> LayerDisk {
        self.layers.disk()
    }

    /// The host preflight of a `create` (ADR-042, D9): `Failed` with every
    /// refused check, else what its overrides let through is reported. The
    /// root's file system is read without a probe: every `create` writes
    /// and syncs the pod's name files there, which is one (ADR-049, D3).
    /// A root on overlayfs gets one mark here too, at every `create` (one
    /// create and one unlink, no sync; D7).
    fn preflight(&self) -> Result<(), SandboxError> {
        let host = preflight::check(&self.sources, self.host);
        let root = preflight::root_file_system(&self.sources, &self.root, self.host, 0);
        let (host, root) = match (host, root) {
            (Ok(host), Ok(root)) => (host, root),
            (host, root) => {
                let mut gaps = host.err().unwrap_or_default();
                gaps.extend(root.err());
                return Err(crate::pod::host(preflight::render(&gaps)));
            }
        };
        let mut overridden = lock(&self.overridden);
        overridden.retain(|o| matches!(o, Overridden::RunnerSwap { .. }));
        overridden.extend(host);
        overridden.extend(root);
        Ok(())
    }

    /// The result of a teardown, with what the pod left kept for
    /// [`LinuxSandbox::sweep`].
    fn keep(&self, torn: Result<(), Torn>) -> Result<(), String> {
        torn.map_err(|torn| {
            if let Some(left) = torn.left {
                lock(&self.leftovers).push(*left);
            }
            torn.why
        })
    }

    /// Tries again to end the pods that were left and to remove the layer
    /// directories whose removal failed (ADR-073, D4), and whether no pod
    /// is left.
    fn sweep(&self) -> bool {
        self.layers.retry_removals();
        let mut leftovers = lock(&self.leftovers);
        leftovers.retain_mut(|left| !left.retry(&self.layers));
        leftovers.is_empty()
    }

    pub(crate) fn pod(&self, id: &SandboxId) -> Result<Arc<Pod>, SandboxError> {
        lock(&self.pods)
            .get(id)
            .cloned()
            .ok_or(SandboxError::UnknownSandbox)
    }

    /// Everything `create` refuses before it leases a root filesystem or
    /// starts a process: a malformed workspace, unknown layers, paths that
    /// collide, too few inodes, a broker that is no socket. Returns the
    /// workspace, the caps of its reads and the mounted layers, which
    /// `parts` counts.
    ///
    /// Whose a refusal is (ADR-087): limits, containers or dependency
    /// paths that do not fit the workspace are the workload's, what the
    /// caller asked for; the spec's brokers, layers and user
    /// (`SpecProblem::origin`), a workspace that does not decode, a layer
    /// the adapter does not hold and a broker that is no socket are the
    /// runner's, the host's.
    fn admit(
        &self,
        spec: &SandboxSpec,
        parts: &mut Parts,
    ) -> Result<(Workspace, ReadCaps, Vec<crate::layers::Dependency>), Refused> {
        let workload = |why: &str| Refused::workload(String::from(why));
        spec.check().map_err(|e| Refused {
            why: e.to_string(),
            origin: e.origin(),
        })?;
        let limits = &spec.limits;
        let workspace = Workspace::decode(spec.workspace.as_bytes(), DEFAULT_MAX_NODES)
            .map_err(|e| Refused::host(format!("the workspace: {e}")))?;
        let caps = ReadCaps {
            export: Caps::for_workspace(limits.workspace_bytes)
                .ok_or_else(|| workload("workspace_bytes leaves no room for an export's names"))?,
            // ADR-057: only a Prepare pod is sealed.
            seal: match spec.phase {
                Phase::Prepare => {
                    Some(Caps::for_seal(limits.workspace_bytes).ok_or_else(|| {
                        workload("workspace_bytes leaves no room for a seal's names")
                    })?)
                }
                Phase::Agent | Phase::Verify => None,
            },
        };
        let dependencies = self
            .layers
            .mount(&spec.dependencies)
            .map_err(Refused::host)?;
        parts.layers = spec.dependencies.clone();
        if let Some(why) = conflict(&dependencies, &workspace) {
            return Err(Refused::workload(why));
        }
        let needed = inodes(&dependencies, &workspace);
        if needed > limits.workspace_inodes {
            return Err(Refused::workload(format!(
                "the workspace needs {needed} inodes, workspace_inodes is {}",
                limits.workspace_inodes
            )));
        }
        for broker in &spec.brokers {
            check_broker(broker).map_err(Refused::host)?;
        }
        Ok((workspace, caps, dependencies))
    }

    fn build(&self, spec: &SandboxSpec, n: u64, parts: &mut Parts) -> Result<ReadCaps, Refused> {
        let (workspace, caps, dependencies) = self.admit(spec, parts)?;
        let builder = Builder {
            parent: &self.parent,
            rootfs: &*self.rootfs,
            faults: &self.faults,
            dir: pods_dir(&self.root).join(n.to_string()),
            cgroup: format!("{}-{n}", self.prefix),
            shim: self.shim.as_deref(),
        };
        builder.build(spec, &workspace, &dependencies, parts)?;
        Ok(caps)
    }
}

/// Makes a sealed layer durable before any pod can mount it, with a
/// `syncfs` of its file system (ADR-046 D6, a requirement on #8). The
/// runner does it itself, outside every sandbox's cgroup: a layer's nodes
/// left dirty would let an `fsync` in a pod run their commit, on btrfs
/// possibly a full one, in a task under the pod's CPU limit.
fn durable(dir: &Path) -> Result<(), SandboxError> {
    let layer = fs::File::open(dir).map_err(|e| host(format!("{}: {e}", dir.display())))?;
    boneli_sys::sync_filesystem(&layer)
        .map_err(|e| host(format!("the sealed layer {}: {e}", dir.display())))
}

/// A broker's socket is a Unix socket at a path without a symlink: the
/// sandbox binds whatever is there, read-only, where the shim connects.
fn check_broker(broker: &Broker) -> Result<(), String> {
    let path = Path::new(&broker.socket);
    let at = |why: String| format!("the socket of broker {:?} {why}", broker.name.as_str());
    let meta = fs::symlink_metadata(path).map_err(|e| at(format!("cannot be looked at: {e}")))?;
    if !meta.file_type().is_socket() {
        return Err(at(String::from("is not a Unix socket")));
    }
    match path.canonicalize() {
        Ok(real) if real == path => Ok(()),
        Ok(_) => Err(at(String::from("is not a path without symlinks"))),
        Err(e) => Err(at(format!("cannot be resolved: {e}"))),
    }
}

impl Sandbox for LinuxSandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.sweep();
        self.preflight()?;
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let mut parts = Parts::default();
        let pod = match self.build(spec, n, &mut parts) {
            Ok(caps) => Pod::new(spec, caps, parts),
            // A cleanup that fails too leaves the refusal whose it was.
            Err(Refused { why, origin }) => {
                return Err(failed(
                    match self.faults.cleaned(self.keep(parts.teardown(&self.layers))) {
                        Ok(()) => why,
                        Err(also) => format!("{why}; its cleanup: {also}"),
                    },
                    origin,
                ));
            }
        };
        self.faults.created(&pod);
        if let Err(error) = pod.verify() {
            return Err(
                match self.faults.cleaned(self.keep(pod.destroy(&self.layers))) {
                    Ok(()) => error,
                    Err(also) => failed(format!("{error}; its cleanup: {also}"), error.origin()),
                },
            );
        }
        let id = SandboxId::new(format!("sandbox-{n}"));
        lock(&self.pods).insert(id.clone(), Arc::new(pod));
        Ok(id)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.pod(id)?.exec(command, limits, &self.faults)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.pod(id)?.start(command, &self.faults)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.pod(id)?.service_refusals()
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        let pod = self.pod(id)?;
        // No file that fits the workspace's tmpfs is longer; a sparse one
        // can read as more.
        let max = pod.workspace_bytes();
        pod.read(&self.faults, |root| {
            tree::read_file(root, path, max).map_err(|e| e.into_sandbox())
        })
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        let pod = self.pod(id)?;
        pod.read(&self.faults, |root| {
            tree::export(root, pod.export_caps()).map_err(|e| e.into_sandbox())
        })
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        let pod = self.pod(id)?;
        // One walk under the same freeze as `export` (ADR-089, D1).
        pod.read(&self.faults, |root| {
            let (workspace, skipped) =
                tree::export_with_skipped(root, pod.export_caps()).map_err(|e| e.into_sandbox())?;
            Ok(WorkspaceExport { workspace, skipped })
        })
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        let pod = self.pod(id)?;
        // Nothing the agent wrote becomes a layer (invariant 6).
        if pod.phase() != Phase::Prepare {
            return Err(host(format!(
                "only a Prepare sandbox can be sealed, this one is {:?}",
                pod.phase()
            )));
        }
        // A dependency tree is no workspace: the seal's own caps (ADR-057).
        let caps = *pod
            .seal_caps()
            .ok_or_else(|| host(String::from("the Prepare pod has no seal caps")))?;
        // The grant of the total (ADR-073, D2), after the directories a
        // release or a failed seal left were tried again. A total that
        // leaves no room for one node refuses here: no layer number, no
        // directory, no freeze.
        self.layers.retry_removals();
        // A total other layers hold is the host's (ADR-087).
        let sealing = self.layers.begin(self.layer_disk_budget).map_err(host)?;
        self.faults.seal_granted();
        let dir = sealing.dir().to_path_buf();
        let budget = sealing.budget();
        let sealed = pod.read(&self.faults, |root| {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| host(format!("{}: {e}", dir.display())))?;
            // Stops early once a destroy began (ADR-057); the destroy's
            // `Failed` then stands for the operation, as for an exec.
            let copied = tree::copy_tree(root, paths, &dir, &caps, pod.destroying_flag(), budget);
            self.faults.copied(&copied);
            copied.map_err(|e| e.into_sandbox())
        });
        // After the thaw, the rest of the layer reaches the disk: the pod
        // waited only for the write-back of each file whose blocks take
        // more than `tree::FIEMAP_ABOVE_BYTES`, which its extent count
        // needs (ADR-064, D1).
        let sealed = sealed.and_then(|charge| durable(&dir).map(|()| charge));
        // The unused part of the grant goes back with the layer; a failed
        // seal's whole grant once its partial directory is gone (D3).
        match sealed {
            Ok(charge) => Ok(sealing.commit(paths.to_vec(), charge)),
            Err(error) => Err(match self.faults.cleaned(sealing.abandon()) {
                Ok(()) => error,
                Err(also) => failed(format!("{error}; the partial copy: {also}"), error.origin()),
            }),
        }
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.sweep();
        self.layers.release(layer).map_err(host)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let pod = lock(&self.pods)
            .remove(id)
            .ok_or(SandboxError::UnknownSandbox)?;
        let destroyed = self.keep(pod.destroy(&self.layers)).map_err(host);
        if destroyed.is_ok() {
            self.sweep();
        }
        destroyed
    }
}

impl Drop for LinuxSandbox {
    /// A drop cannot return an error, so a failure is written to stderr, as
    /// `boneli-sys` does for a cgroup it could not remove.
    fn drop(&mut self) {
        for (id, pod) in std::mem::take(&mut *lock(&self.pods)) {
            if let Err(e) = self.keep(pod.destroy(&self.layers)) {
                eprintln!("boneli-sandbox-linux: destroy {}: {e}", id.as_str());
            }
        }
        let deadline = Instant::now() + self.faults.leftover_bound(KILL_BOUND);
        while !self.sweep() && Instant::now() < deadline {
            std::thread::sleep(LEFTOVER_POLL);
        }
        let left = std::mem::take(&mut *lock(&self.leftovers));
        if !left.is_empty() {
            // It may have a layer of the root mounted.
            left.into_iter().for_each(Leftover::forget);
            return;
        }
        if let Err(e) = remove(&self.root) {
            eprintln!("boneli-sandbox-linux: {e}");
        }
    }
}
