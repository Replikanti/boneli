//! A live pod (ADR-042, D3 to D8): its processes, its storage, the locks
//! around them, and the operations on it.
//!
//! Locks, outermost first: the pod's state, held by `exec`, `start`,
//! `copy_out`, `export` and `seal` for their whole run, so a freeze never
//! lands inside an exec of the same pod; then the cgroup (read, except by
//! the teardown) and the list of services, each held briefly or under the
//! state. `destroy` kills through the cgroup before it takes the state, so
//! it waits for no running command, and `service_refusals` takes only the
//! list of services, so it answers while one runs.

use std::ffi::OsString;
use std::fs::{DirBuilder, File, Permissions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use boneli_app::{
    BROKER_DIR, Broker, Command, ContainerName, ExecResult, ExitStatus, FaultOrigin, LayerRef,
    Limits, Phase, PodLimits, SandboxError, SandboxSpec, ServiceRefusals,
};
use boneli_sys::seccomp::Denials;
use boneli_sys::{
    Anchor, AnchorSpec, Cgroup, Child, CpuMax, End, ExecSpec, Families, Hostname, Ids, InsidePath,
    Mount, Parent, Root, Stdio, Stream,
};
use boneli_workspace::{DEFAULT_MAX_NODES, MaterializeError, Metadata, materialize};

use crate::config::{LeasedRootfs, MAX_IMAGE_LAYERS, Rootfs};
use crate::faults::Faults;
use crate::layers::{Dependency, Layers, mount_points, remove};
use crate::names;
use crate::outcome::{self, AtLimit, Counts, Hit, KILL_BOUND, LimitCounts, SETUP_BOUND};
use crate::tree::{Caps, Workspace};

/// Where the workspace is in the first container.
const WORKSPACE: &str = "/workspace";

/// Where a broker's socket is bound (ADR-042, D2): where the shim
/// connects to it (ADR-050).
fn broker_path(broker: &Broker) -> String {
    broker.name.socket_inside()
}

/// Where the shim is bound in every container of a pod whose adapter has
/// one (ADR-050): next to the broker sockets, which end in `.sock`, so no
/// broker name can take its place.
pub const SHIM_PATH: &str = "/run/boneli/shim";

pub(crate) fn failed(detail: String, origin: FaultOrigin) -> SandboxError {
    SandboxError::Failed { detail, origin }
}

/// A failure of the runner, its host or the sandbox's own pieces
/// (ADR-087).
pub(crate) fn host(detail: String) -> SandboxError {
    failed(detail, FaultOrigin::Host)
}

/// Why a `create` was refused before its pod stood, and whose that is
/// (ADR-087).
#[derive(Debug)]
pub(crate) struct Refused {
    pub(crate) why: String,
    pub(crate) origin: FaultOrigin,
}

impl Refused {
    /// The runner's own pieces failed: the host's.
    pub(crate) fn host(why: String) -> Refused {
        Refused {
            why,
            origin: FaultOrigin::Host,
        }
    }

    /// What the caller asked for does not fit: the workload's.
    pub(crate) fn workload(why: String) -> Refused {
        Refused {
            why,
            origin: FaultOrigin::Workload,
        }
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A service of the pod.
#[derive(Debug)]
pub(crate) struct Service {
    container: ContainerName,
    program: String,
    child: Child,
}

/// A container of the pod.
pub(crate) struct Container {
    name: ContainerName,
    anchor: Anchor,
    /// Its `/dev`, opened at the fill point: a service's standard
    /// descriptors are opened there, on the container's own read-only
    /// mounts, so that what the workload does to them reaches no inode of
    /// the host (ADR-045, D7).
    dev: OwnedFd,
}

/// Everything a pod holds, from the first piece `create` makes on, so that
/// one teardown ends a failed `create` and a `destroy` alike. The fields
/// are declared in the order of the teardown, which a drop then follows.
#[derive(Default)]
pub(crate) struct Parts {
    pub cgroup: Option<Cgroup>,
    /// The root of the workspace's tmpfs, opened at the fill point, before
    /// the dependency binds: a bind above it answers EXDEV (D5).
    pub workspace: Option<OwnedFd>,
    pub services: Vec<Service>,
    /// Programs nothing looks at any more: killed and not ended within
    /// [`KILL_BOUND`], or started while the pod was being destroyed or had
    /// failed. They stay until the teardown, because dropping one waits for
    /// it without a bound.
    pub stuck: Vec<Child>,
    /// In the order of the spec's.
    pub containers: Vec<Container>,
    pub leases: Vec<Box<dyn LeasedRootfs>>,
    pub dir: Option<PathBuf>,
    /// The layers counted as mounted.
    pub layers: Vec<LayerRef>,
}

/// A teardown that did not end as it should.
pub(crate) struct Torn {
    pub why: String,
    /// What the pod left, for [`Leftover::retry`].
    pub left: Option<Box<Leftover>>,
}

impl Parts {
    /// Ends the pod: every process, then what kept its storage, the leases
    /// after the processes that mounted their layers, and its directory
    /// last (D4 to D8).
    ///
    /// While the cgroup could not be removed, something may run in it, and
    /// dropping a child or an anchor would wait for it without a bound. So
    /// all of it stays as it is, the layers count as mounted, the error
    /// names the cgroup, and the caller tries again later.
    pub(crate) fn teardown(mut self, layers: &Layers) -> Result<(), Torn> {
        let mut problems = Vec::new();
        if let Some(cgroup) = self.cgroup.take() {
            let path = cgroup.path().to_path_buf();
            if let Err(e) = cgroup.destroy() {
                problems.push(e.to_string());
                if !matches!(e, boneli_sys::Error::CgroupTeardown { removed: true, .. }) {
                    return Err(Torn {
                        why: problems.join("; "),
                        left: Some(Box::new(Leftover {
                            cgroup: path,
                            parts: self,
                        })),
                    });
                }
            }
        }
        problems.extend(self.finish(layers));
        if problems.is_empty() {
            Ok(())
        } else {
            Err(Torn {
                why: problems.join("; "),
                left: None,
            })
        }
    }

    /// The rest of the teardown, once nothing of the pod runs.
    fn finish(mut self, layers: &Layers) -> Option<String> {
        // The descriptor alone keeps the tmpfs and what was written to it.
        drop(self.workspace.take());
        self.services.clear();
        self.stuck.clear();
        self.containers.clear();
        self.leases.clear();
        let problem = self.dir.as_ref().and_then(|dir| remove(dir).err());
        layers.unmount(&self.layers);
        problem
    }
}

/// A pod whose cgroup could not be removed: a task that is slow to die keeps
/// it, and `Cgroup::destroy` waits 10 s for that.
pub(crate) struct Leftover {
    cgroup: PathBuf,
    parts: Parts,
}

impl Leftover {
    /// Kills what is left in the cgroup and removes it, and then everything
    /// else of the pod; false if the cgroup is still there. By path: the
    /// name is this adapter's alone, and the descriptors went with the first
    /// try.
    pub(crate) fn retry(&mut self, layers: &Layers) -> bool {
        // Fails where the cgroup is gone, which the removal shows.
        let _ = std::fs::write(self.cgroup.join("cgroup.kill"), "1");
        match std::fs::remove_dir(&self.cgroup) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        boneli_sys::forget_removed_cgroup(&self.cgroup);
        if let Some(problem) = std::mem::take(&mut self.parts).finish(layers) {
            eprintln!("boneli-sandbox-linux: {problem}");
        }
        true
    }

    /// Gives up on it, at the end of the adapter: its processes may run, so
    /// nothing waits for them, and what they may have mounted stays.
    pub(crate) fn forget(self) {
        eprintln!(
            "boneli-sandbox-linux: {} is left behind",
            self.cgroup.display()
        );
        std::mem::forget(self);
    }
}

/// What `create` builds a pod from.
pub(crate) struct Builder<'a> {
    pub parent: &'a Parent,
    pub rootfs: &'a dyn Rootfs,
    pub faults: &'a Faults,
    /// The pod's directory, which does not exist yet.
    pub dir: PathBuf,
    /// The name of the pod's cgroup, which does not exist yet.
    pub cgroup: String,
    /// The shim bound into every container, if any (ADR-050).
    pub shim: Option<&'a Path>,
}

/// Creates a directory of mode `mode`, whatever the umask.
fn make_dir(path: &Path, mode: u32) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    std::fs::set_permissions(path, Permissions::from_mode(mode))
}

/// Creates a file of mode 0644, whatever the umask.
fn make_file(path: &Path, content: &str) -> io::Result<()> {
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, Permissions::from_mode(0o644))
}

/// Writes back a file or directory the runner made for a pod and waits
/// for it (`fsync`).
fn write_back(path: &Path, faults: &Faults) -> io::Result<()> {
    if faults.skip_write_back(path) {
        return Ok(());
    }
    File::open(path)?.sync_all()?;
    faults.synced(path)
}

/// The directories of a container's files below the pod's directory.
fn container_dir(pod: &Path, k: usize) -> PathBuf {
    pod.join(format!("c{k}"))
}

/// The generated top layer of a container (D7): the mount points, so a root
/// needs none of its own, whatever the image has there. `shim` says whether
/// the shim is bound into it (ADR-050).
fn make_top(top: &Path, first: bool, brokers: &[Broker], shim: bool) -> io::Result<()> {
    make_dir(top, 0o755)?;
    for dir in ["proc", "dev", "tmp", "etc"] {
        make_dir(&top.join(dir), 0o755)?;
    }
    for file in ["hosts", "hostname", "resolv.conf"] {
        make_file(&top.join("etc").join(file), "")?;
    }
    let brokers = if first { brokers } else { &[] };
    if shim || !brokers.is_empty() {
        make_dir(&top.join("run"), 0o755)?;
        make_dir(&top.join(BROKER_DIR.trim_start_matches('/')), 0o755)?;
    }
    if shim {
        make_file(&top.join(SHIM_PATH.trim_start_matches('/')), "")?;
    }
    if !first {
        return Ok(());
    }
    make_dir(&top.join("workspace"), 0o755)?;
    for broker in brokers {
        make_file(&top.join(broker_path(broker).trim_start_matches('/')), "")?;
    }
    Ok(())
}

/// The mounts of one container.
pub(crate) struct ContainerMounts<'a> {
    /// Whether it is the first container, which holds the workspace, the
    /// dependencies and the brokers.
    pub first: bool,
    pub limits: &'a PodLimits,
    /// The directory of its name files.
    pub files: &'a Path,
    pub dependencies: &'a [Dependency],
    pub brokers: &'a [Broker],
    /// The shim's host path, bound into every container (ADR-050).
    pub shim: Option<&'a Path>,
}

/// The mounts of one container and how many come before the fill point:
/// the one place a pod's mount list is built. The writable storage is
/// tmpfs, sized by the spec (D4); every host path is bound read-only, with
/// no way to say otherwise, because before Linux 6.11 a sandboxed process
/// can change `security.*` attributes of any file in a writable bind
/// (ADR-045, D7), and there is no writable overlay, whose last unmount syncs
/// the file system of its upper directory (#165)
/// (`no_pod_mount_is_a_writable_bind`). An exec or a service has no list of
/// its own: it works on a copy of its container's mounts with a procfs of
/// its own (`boneli-sys`, `plan_joined`).
pub(crate) fn mounts(c: &ContainerMounts<'_>) -> Result<(Vec<Mount>, usize), boneli_sys::Error> {
    let mut out = Vec::new();
    if c.first {
        out.push(Mount::Tmpfs {
            target: InsidePath::new(WORKSPACE)?,
            size_bytes: c.limits.workspace_bytes,
            inodes: Some(c.limits.workspace_inodes),
            // What `materialize` requires of its target.
            mode: 0o700,
        });
    }
    out.push(Mount::Tmpfs {
        target: InsidePath::new("/tmp")?,
        size_bytes: c.limits.tmp_bytes,
        inodes: None,
        mode: 0o1777,
    });
    out.push(Mount::Proc {
        target: InsidePath::new("/proc")?,
    });
    out.push(Mount::Dev {
        target: InsidePath::new("/dev")?,
        shm_size_bytes: c.limits.shm_bytes,
    });
    let fill_at = out.len();
    let mut bind = |source: PathBuf, target: &str| -> Result<(), boneli_sys::Error> {
        out.push(Mount::Bind {
            source,
            target: InsidePath::new(target)?,
            writable: false,
        });
        Ok(())
    };
    for file in ["hosts", "hostname", "resolv.conf"] {
        bind(c.files.join(file), &format!("/etc/{file}"))?;
    }
    if let Some(shim) = c.shim {
        bind(shim.to_path_buf(), SHIM_PATH)?;
    }
    if c.first {
        for dependency in c.dependencies {
            bind(
                dependency.source.clone(),
                &format!("{WORKSPACE}/{}", dependency.path.as_str()),
            )?;
        }
        for broker in c.brokers {
            bind(PathBuf::from(&broker.socket), &broker_path(broker))?;
        }
    }
    Ok((out, fill_at))
}

/// The layers of a container's root, bottom first: the image's and the
/// pod's own on top. So a root always has two at least and is an overlay,
/// whose root is an inode of its own: the Landlock rule of every program is
/// on that inode, where on a root of one layer, a bind of a host directory,
/// it would name the host's directory and every host file beneath it
/// (ADR-047, known limits).
fn root_layers(image: Vec<PathBuf>, top: PathBuf) -> Vec<PathBuf> {
    let mut layers = image;
    layers.push(top);
    layers
}

/// A layer list of a lease, checked: the kernel resolves the paths without
/// following a symlink, and an error there would name a setup step.
fn check_layers(layers: &[PathBuf]) -> Result<(), String> {
    if layers.is_empty() || layers.len() > MAX_IMAGE_LAYERS {
        return Err(format!(
            "the root filesystem has {} layers, 1 to {MAX_IMAGE_LAYERS} can be mounted",
            layers.len()
        ));
    }
    for (k, layer) in layers.iter().enumerate() {
        if !layer.is_absolute() {
            return Err(format!("layer {k} is not an absolute path"));
        }
        match layer.canonicalize() {
            Ok(real) if real == *layer => {}
            Ok(_) => return Err(format!("layer {k} is not a path without symlinks")),
            Err(e) => return Err(format!("layer {k}: {e}")),
        }
    }
    Ok(())
}

impl Builder<'_> {
    /// Builds the pod into `parts`, which the caller tears down on an
    /// error: the leases, the directory, the cgroup with every limit, then
    /// one anchor per container, the first with the workspace copied in
    /// (D3).
    pub(crate) fn build(
        &self,
        spec: &SandboxSpec,
        workspace: &Workspace,
        dependencies: &[Dependency],
        parts: &mut Parts,
    ) -> Result<(), Refused> {
        let ids = Ids::new(spec.user, spec.user).map_err(|e| Refused::host(e.to_string()))?;
        let mut images = Vec::new();
        for container in &spec.containers {
            let at = |e: String| format!("container {:?}: {e}", container.name.as_str());
            let lease = self
                .rootfs
                .lease(&container.rootfs)
                .map_err(|e| Refused::host(at(format!("lease its root filesystem: {e}"))))?;
            let layers = lease.layers().to_vec();
            parts.leases.push(lease);
            check_layers(&layers).map_err(at).map_err(Refused::host)?;
            images.push(layers);
        }
        let io = |e: io::Error| Refused::host(format!("{}: {e}", self.dir.display()));
        // Before it is made, so that a half-made one is removed too.
        parts.dir = Some(self.dir.clone());
        make_dir(&self.dir, 0o700).map_err(io)?;
        for k in 0..spec.containers.len() {
            let dir = container_dir(&self.dir, k);
            make_dir(&dir, 0o700).map_err(io)?;
            make_dir(&dir.join("root"), 0o755).map_err(io)?;
            make_top(&dir.join("top"), k == 0, &spec.brokers, self.shim.is_some()).map_err(io)?;
        }
        let limits = boneli_sys::Limits {
            memory_max: spec.limits.memory_bytes,
            // Swap would move tmpfs pages onto the host's disk (D4).
            memory_swap_max: 0,
            pids_max: u64::from(spec.limits.processes),
            cpu: CpuMax {
                quota_us: u64::from(spec.limits.cpu_millis) * 100,
                period_us: 100_000,
            },
        };
        let cgroup = Cgroup::create(self.parent, &self.cgroup, &limits)
            .map_err(|e| Refused::host(format!("the pod's cgroup: {e}")))?;
        let cgroup = &*parts.cgroup.insert(cgroup);
        for (k, (container, layers)) in spec.containers.iter().zip(images).enumerate() {
            let at = |e: String| format!("container {:?}: {e}", container.name.as_str());
            let sys = |e: boneli_sys::Error| Refused::host(at(e.to_string()));
            let dir = container_dir(&self.dir, k);
            let (mounts, fill_at) = mounts(&ContainerMounts {
                first: k == 0,
                limits: &spec.limits,
                files: &dir,
                dependencies,
                brokers: &spec.brokers,
                shim: self.shim,
            })
            .map_err(sys)?;
            let layers = root_layers(layers, dir.join("top"));
            let anchor = AnchorSpec {
                ids,
                root: Root {
                    layers,
                    staging: dir.join("root"),
                    mounts,
                    hostname: Hostname::new(container.name.as_str()).map_err(sys)?,
                    cwd: InsidePath::root(),
                },
                fill_at,
                pins: parts.leases[k]
                    .pin_descriptors()
                    .map_err(|e| Refused::host(at(format!("pin its layers: {e}"))))?,
                cgroup,
                setup_timeout: SETUP_BOUND,
            };
            let mut anchor = match parts.containers.first() {
                None => Anchor::create(&anchor),
                Some(first) => first.anchor.join(&anchor),
            }
            .map_err(sys)?;
            let fill = anchor.fill().map_err(sys)?;
            let dev = fill
                .open(&InsidePath::new("/dev").map_err(sys)?)
                .map_err(sys)?;
            if k == 0 {
                let root = fill
                    .open(&InsidePath::new(WORKSPACE).map_err(sys)?)
                    .map_err(sys)?;
                copy_in(workspace, dependencies, root.as_fd())?;
                parts.workspace = Some(root);
                self.write_names(spec, fill.loopback())
                    .map_err(Refused::host)?;
            }
            self.faults
                .before_resume(k + 1 == spec.containers.len(), &dir);
            fill.resume().map_err(sys)?;
            parts.containers.push(Container {
                name: container.name.clone(),
                anchor,
                dev,
            });
        }
        Ok(())
    }

    /// Writes the name files of every container (D7), once the pod's first
    /// anchor has told which loopback addresses `lo` holds, and writes them
    /// back with their directories before any container resumes. They are
    /// bound into the pod as host inodes, so an `fsync` of a fresh one in a
    /// pod would run its commit in a task under the pod's CPU limit, as for
    /// a sealed layer (ADR-046 C and D6); the runner does it here, outside
    /// the pod's cgroup.
    fn write_names(&self, spec: &SandboxSpec, families: Families) -> Result<(), String> {
        let all: Vec<ContainerName> = spec.containers.iter().map(|c| c.name.clone()).collect();
        let hosts = names::hosts(&all, families).ok_or("the pod's lo has no 127.0.0.1")?;
        fn at(path: &Path) -> impl FnOnce(io::Error) -> String + '_ {
            move |e| format!("{}: {e}", path.display())
        }
        for (k, name) in all.iter().enumerate() {
            let dir = container_dir(&self.dir, k);
            for (file, content) in [
                ("hosts", hosts.as_str()),
                ("hostname", names::hostname(name).as_str()),
                ("resolv.conf", names::RESOLV_CONF),
            ] {
                let path = dir.join(file);
                make_file(&path, content)
                    .and_then(|()| write_back(&path, self.faults))
                    .map_err(at(&path))?;
            }
            write_back(&dir, self.faults).map_err(at(&dir))?;
        }
        write_back(&self.dir, self.faults).map_err(at(&self.dir))
    }
}

/// Writes the workspace and the dependency mount points into the tmpfs
/// behind `root`, its empty root of mode 0700 (D4). Through `/.`, because
/// the descriptor's own name is a symlink, which `materialize` refuses as a
/// target.
fn copy_in(
    workspace: &Workspace,
    dependencies: &[Dependency],
    root: BorrowedFd<'_>,
) -> Result<(), Refused> {
    let target = PathBuf::from(format!("/proc/self/fd/{}/.", root.as_raw_fd()));
    materialize(
        workspace,
        &target,
        &mount_points(dependencies),
        DEFAULT_MAX_NODES,
        // The snapshot carries its one-commit `.git` on purpose (D1).
        Metadata::Carry,
    )
    .map_err(|e| Refused {
        why: format!("the workspace copy-in: {e}"),
        origin: copy_in_origin(&e),
    })
}

/// Whose a failed copy-in is (ADR-087): only what the source tree holds
/// is the workload's, an item of a shape the copy refuses, more nodes than
/// the cap, and a tree that does not fit the `workspace_bytes` and
/// `workspace_inodes` the caller set (`ENOSPC`, `EDQUOT`) or holds a name
/// too long (`ENAMETOOLONG`). The adapter's own target directory, a parent
/// in it that is no directory (the decoded workspace has no entry beneath
/// a file, so only the target can hold one) and every other I/O error
/// (`EMFILE` of a runner with many pods, `ENOMEM`, `EIO`) are the host's
/// (review run 1 of #317, finding 5).
fn copy_in_origin(e: &MaterializeError) -> FaultOrigin {
    use std::io::ErrorKind;
    match e {
        MaterializeError::Metadata(_)
        | MaterializeError::AtGitlink(_)
        | MaterializeError::GitlinkBeneathEntry(_)
        | MaterializeError::TooManyNodes { .. } => FaultOrigin::Workload,
        MaterializeError::Io(_, io) => match io.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded | ErrorKind::InvalidFilename => {
                FaultOrigin::Workload
            }
            _ => FaultOrigin::Host,
        },
        MaterializeError::Directory(_) | MaterializeError::NotADirectory(_) => FaultOrigin::Host,
    }
}

/// What an operation gave, for the checks that follow it.
struct Ran<T> {
    result: Result<T, SandboxError>,
    /// The record of the exec that ended, for the third check.
    denials: Option<Denials>,
    /// Why the pod has failed, found by the operation itself; the host's.
    fatal: Option<Hit>,
}

impl<T> Ran<T> {
    fn new(result: Result<T, SandboxError>) -> Ran<T> {
        Ran {
            result,
            denials: None,
            fatal: None,
        }
    }

    /// The operation found the pod failed.
    fn fatal(why: String) -> Ran<T> {
        Ran {
            result: Err(host(why.clone())),
            denials: None,
            fatal: Some(Hit::host(why)),
        }
    }
}

/// A pod's state, under its lock.
struct State {
    /// The pieces, without the cgroup and the services, which have locks of
    /// their own.
    parts: Parts,
    /// Why the pod has failed and whose that is; every operation but
    /// `service_refusals` and `destroy` is refused from then on.
    failed: Option<Hit>,
}

/// The caps of a pod's tree reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadCaps {
    /// The export's, the format's (`Caps::for_workspace`, ADR-042 D5).
    pub(crate) export: Caps,
    /// The seal's (`Caps::for_seal`, ADR-057); `None` unless the pod is a
    /// `Prepare` pod, the only phase a seal reads.
    pub(crate) seal: Option<Caps>,
}

/// A live pod.
pub(crate) struct Pod {
    phase: Phase,
    workspace_bytes: u64,
    caps: ReadCaps,
    /// Set by `destroy` before it kills.
    destroying: AtomicBool,
    /// `None` once the pod is destroyed.
    state: Mutex<Option<State>>,
    cgroup: RwLock<Option<Cgroup>>,
    /// `None` once the pod is destroyed.
    services: Mutex<Option<Vec<Service>>>,
}

impl Pod {
    /// The pod of these pieces, all in place.
    pub(crate) fn new(spec: &SandboxSpec, caps: ReadCaps, mut parts: Parts) -> Pod {
        Pod {
            phase: spec.phase,
            workspace_bytes: spec.limits.workspace_bytes,
            caps,
            destroying: AtomicBool::new(false),
            cgroup: RwLock::new(parts.cgroup.take()),
            services: Mutex::new(Some(std::mem::take(&mut parts.services))),
            state: Mutex::new(Some(State {
                parts,
                failed: None,
            })),
        }
    }

    pub(crate) fn phase(&self) -> Phase {
        self.phase
    }

    pub(crate) fn workspace_bytes(&self) -> u64 {
        self.workspace_bytes
    }

    /// The caps of `export`.
    pub(crate) fn export_caps(&self) -> &Caps {
        &self.caps.export
    }

    /// The caps of `seal`; `None` for a pod that is no `Prepare` pod.
    pub(crate) fn seal_caps(&self) -> Option<&Caps> {
        self.caps.seal.as_ref()
    }

    fn destroying(&self) -> bool {
        self.destroying.load(Ordering::SeqCst)
    }

    /// The flag `destroy` sets before it kills: a seal's walk stops at it
    /// (ADR-057), so the destroy, which waits for the pod's lock, does not
    /// wait for the whole copy.
    pub(crate) fn destroying_flag(&self) -> &AtomicBool {
        &self.destroying
    }

    fn cgroup<T>(&self, f: impl FnOnce(&Cgroup) -> T) -> Option<T> {
        let guard = self.cgroup.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(f)
    }

    /// The pod's OOM counts, in the order [`outcome::read_counts`] sets;
    /// `None` once its cgroup is gone.
    fn counts(&self) -> Option<Counts> {
        self.cgroup(|c| {
            outcome::read_counts(
                || c.oom_kills(),
                || c.memory_oom_events(),
                || c.stats_keeper(),
            )
        })
    }

    /// The pod's own limit counts, read before a command's start and
    /// again after it failed (ADR-087, D2).
    fn limit_counts(&self) -> LimitCounts {
        self.cgroup(|c| LimitCounts {
            pids: c.pids_max_hits().ok().flatten(),
            oom: c.memory_oom_events().ok(),
        })
        .unwrap_or_default()
    }

    /// What the pod's limits did while a start that failed ran, from the
    /// counts read before it (ADR-087, `AtLimit::between`). The pids count
    /// after the failure is kept only where the mount options, read again,
    /// still count the pod's own refusals apart (review run 3 of #317,
    /// finding 5). A mountinfo that cannot be read shows no limit.
    fn at_limit(&self, before: LimitCounts, faults: &Faults) -> AtLimit {
        let mountinfo = faults.mountinfo(Cgroup::mountinfo()).ok();
        let after = self
            .cgroup(|c| LimitCounts {
                pids: mountinfo
                    .as_deref()
                    .and_then(|m| c.pids_max_hits_rechecked(m).ok().flatten()),
                oom: c.memory_oom_events().ok(),
            })
            .unwrap_or_default();
        AtLimit::between(before, after)
    }

    /// How many periods the pod's own `cpu.max` throttled it so far, read
    /// before and after every exec (ADR-087, D6); `None` where it cannot
    /// be read.
    fn throttled_count(&self) -> Option<u64> {
        self.cgroup(|c| c.cpu_throttled().ok()).flatten()
    }

    /// [`Pod::operate_then`] without a commit.
    fn operate<T>(&self, op: impl FnOnce(&mut State) -> Ran<T>) -> Result<T, SandboxError> {
        self.operate_then(op, |_| {})
    }

    /// Runs an operation under the pod's lock, then the checks of D8, then,
    /// still under the lock, `commit` when the operation gave `Ok` and no
    /// check hit. A hit fails the pod for good, whatever the operation gave.
    fn operate_then<T>(
        &self,
        op: impl FnOnce(&mut State) -> Ran<T>,
        commit: impl FnOnce(&mut State),
    ) -> Result<T, SandboxError> {
        let mut guard = lock(&self.state);
        let Some(state) = guard.as_mut() else {
            return Err(SandboxError::UnknownSandbox);
        };
        if self.destroying() {
            return Err(SandboxError::UnknownSandbox);
        }
        if let Some(hit) = &state.failed {
            return Err(failed(
                format!("the sandbox has failed before: {}", hit.why),
                hit.origin,
            ));
        }
        let ran = op(state);
        let mut hits = self.check(state, ran.denials.as_ref());
        hits.extend(ran.fatal);
        // After the checks, which a kill in between trips; the destroy is
        // why they did.
        if self.destroying() {
            return Err(host(String::from(
                "the sandbox was destroyed while the operation ran",
            )));
        }
        if hits.is_empty() {
            if ran.result.is_ok() {
                commit(state);
            }
            return ran.result;
        }
        let (kept, error) = outcome::failure(&hits, ran.result.as_ref().err());
        state.failed = Some(kept);
        Err(error)
    }

    /// The five checks (D8), the OOM kill first: a group kill trips the last
    /// two as well. The anchors are looked at before the counts are read,
    /// and the counts again while a group kill is due that may have ended
    /// one ([`outcome::look_then_count`], ADR-087 D2; #457): at most
    /// [`outcome::GROUP_COUNT_BOUND`], under the pod's lock, cut by a
    /// `destroy`. The list of services is taken only after that wait, so
    /// `service_refusals` answers during it.
    fn check(&self, state: &State, exec: Option<&Denials>) -> Vec<Hit> {
        let mut deadline = None;
        let (anchors, counts) = outcome::look_then_count(
            || {
                let look = |container: &Container| {
                    let who = format!("the anchor of container {:?}", container.name.as_str());
                    (who, container.anchor.exited())
                };
                state.parts.containers.iter().map(look).collect()
            },
            || self.counts(),
            || {
                let now = Instant::now();
                let deadline = *deadline.get_or_insert(now + outcome::GROUP_COUNT_BOUND);
                let pause = outcome::group_count_pause(now, deadline, self.destroying());
                pause.map(std::thread::sleep).is_some()
            },
        );
        let mut hits = Vec::new();
        // Whose an anchor's end is: the workload's after a verified group
        // kill at the pod's own limit, which takes the anchors too
        // (ADR-087, D2; ADR-132).
        let mut anchor_end = FaultOrigin::Host;
        match counts {
            Some(counts) => {
                anchor_end = outcome::anchor_end_origin(&counts);
                hits.extend(outcome::oom_hit(&counts));
                hits.extend(outcome::keeper_hit(&counts.keeper));
            }
            None => hits.push(Hit::host(String::from("the pod's cgroup is gone"))),
        }
        hits.extend(exec.and_then(|d| outcome::supervisor_hit("the command", d)));
        let services = lock(&self.services);
        for service in services.iter().flatten() {
            let who = format!(
                "the service {:?} of container {:?}",
                service.program,
                service.container.as_str()
            );
            hits.extend(outcome::supervisor_hit(&who, &service.child.denials()));
            // A service is a program the caller started: its end is the
            // workload's.
            hits.extend(outcome::exited_hit(
                &who,
                service.child.exited(),
                FaultOrigin::Workload,
            ));
        }
        for (who, exited) in anchors {
            hits.extend(outcome::exited_hit(&who, exited, anchor_end));
        }
        hits
    }

    /// The checks of D8 alone, at the end of `create`.
    pub(crate) fn verify(&self) -> Result<(), SandboxError> {
        self.operate(|_| Ran::new(Ok(())))
    }

    pub(crate) fn exec(
        &self,
        command: &Command,
        limits: &Limits,
        faults: &Faults,
    ) -> Result<ExecResult, SandboxError> {
        self.operate(|state| self.exec_in(state, command, limits, faults))
    }

    fn exec_in(
        &self,
        state: &mut State,
        command: &Command,
        limits: &Limits,
        faults: &Faults,
    ) -> Ran<ExecResult> {
        let at = |e: String, origin| failed(format!("exec of {:?}: {e}", command.program), origin);
        let (container, spec) = match locate(state, command) {
            Ok(found) => found,
            Err(e) => return Ran::new(Err(at(e, FaultOrigin::Host))),
        };
        let pipes = || io::Result::Ok((container.input()?, io::pipe()?, io::pipe()?));
        let (stdin, (out, out_child), (err, err_child)) = match pipes() {
            Ok(pipes) => pipes,
            Err(e) => return Ran::new(Err(at(e.to_string(), FaultOrigin::Host))),
        };
        let stdio = Stdio {
            stdin,
            stdout: out_child.into(),
            stderr: err_child.into(),
        };
        let before = self.limit_counts();
        let throttled_before = self.throttled_count();
        let mut child = match container.anchor.exec(&spec, stdio) {
            Ok(child) => child,
            Err(e) => {
                let origin =
                    outcome::spawn_origin(&e, &command.program, self.at_limit(before, faults));
                return Ran::new(Err(at(e.to_string(), origin)));
            }
        };
        faults.exec_started(&mut child, &self.destroying);
        // A destroy that sets its flag after this look kills the cgroup
        // after the program was placed in it; one before it may have killed
        // too early for the program to be in, and its teardown kills again.
        if self.destroying() {
            state.parts.stuck.push(child);
            return Ran::new(Err(at(
                String::from("the sandbox is being destroyed"),
                FaultOrigin::Host,
            )));
        }
        let collected = faults.collected(child.collect(
            out.into(),
            err.into(),
            Duration::from_millis(limits.wall_ms),
            limits.output_bytes,
            KILL_BOUND,
        ));
        let collected = match collected {
            Ok(collected) => collected,
            Err(e @ boneli_sys::Error::KillTimeout(_)) => {
                state.parts.stuck.push(child);
                return Ran::fatal(format!("exec of {:?}: {e}", command.program));
            }
            Err(e) => {
                let denials = child.denials();
                state.parts.stuck.push(child);
                return Ran {
                    denials: Some(denials),
                    ..Ran::new(Err(at(e.to_string(), outcome::sys_origin(&e))))
                };
            }
        };
        let denials = child.denials();
        let status = match collected.end {
            End::Exited(ended) => Ok(outcome::status(ended)),
            End::TimedOut => Ok(ExitStatus::TimedOut),
            // A limit the caller set, passed by its command: the workload's.
            End::OverCap(stream) => Err(at(
                format!(
                    "its {} passed output_bytes {}; it was killed",
                    match stream {
                        Stream::Stdout => "standard output",
                        Stream::Stderr => "error output",
                    },
                    limits.output_bytes
                ),
                FaultOrigin::Workload,
            )),
        };
        // Read after the command ended, its kill at the wall limit
        // included: whether the pod's own CPU limit held its tasks back
        // while it ran.
        let throttled = outcome::rose(throttled_before, self.throttled_count());
        let result = status.map(|status| ExecResult {
            status,
            stdout: collected.stdout,
            stderr: collected.stderr,
            refusals: outcome::refusals(&denials),
            throttled,
        });
        Ran {
            denials: Some(denials),
            ..Ran::new(result)
        }
    }

    pub(crate) fn start(&self, command: &Command, faults: &Faults) -> Result<(), SandboxError> {
        // The service joins the list after the checks of its own start: one
        // that died of a refused call right away keeps its record, which
        // only a start that returned Ok has (D10), and the next operation
        // finds it dead. Until then it is held where nothing waits for it.
        self.operate_then(
            |state| {
                let at = |e: String, origin| {
                    failed(format!("start of {:?}: {e}", command.program), origin)
                };
                let (container, spec) = match locate(state, command) {
                    Ok(found) => found,
                    Err(e) => return Ran::new(Err(at(e, FaultOrigin::Host))),
                };
                let stdio = || {
                    io::Result::Ok(Stdio {
                        stdin: container.input()?,
                        stdout: container.null()?,
                        stderr: container.null()?,
                    })
                };
                let stdio = match stdio() {
                    Ok(stdio) => stdio,
                    Err(e) => return Ran::new(Err(at(e.to_string(), FaultOrigin::Host))),
                };
                let before = self.limit_counts();
                match container.anchor.exec(&spec, stdio) {
                    Err(e) => {
                        let at_limit = self.at_limit(before, faults);
                        let origin = outcome::spawn_origin(&e, &command.program, at_limit);
                        Ran::new(Err(at(e.to_string(), origin)))
                    }
                    Ok(child) => {
                        faults.service_started(&child);
                        state.parts.stuck.push(child);
                        Ran::new(Ok(()))
                    }
                }
            },
            |state| {
                // The list is there as long as the state is.
                if let Some(services) = lock(&self.services).as_mut()
                    && let Some(child) = state.parts.stuck.pop()
                {
                    services.push(Service {
                        container: command.container.clone(),
                        program: command.program.clone(),
                        child,
                    });
                }
            },
        )
    }

    /// The services' records, from the list of services alone.
    pub(crate) fn service_refusals(&self) -> Result<Vec<ServiceRefusals>, SandboxError> {
        Ok(lock(&self.services)
            .as_ref()
            .ok_or(SandboxError::UnknownSandbox)?
            .iter()
            .map(|service| ServiceRefusals {
                container: service.container.clone(),
                program: service.program.clone(),
                refusals: outcome::refusals(&service.child.denials()),
            })
            .collect())
    }

    /// Reads the workspace with the pod frozen (D5). The pod is thawed on
    /// every path, before the checks of D8; a freeze or a thaw that fails
    /// leaves a pod whose processes may stand still, so it fails the pod.
    pub(crate) fn read<T>(
        &self,
        faults: &Faults,
        read: impl FnOnce(BorrowedFd<'_>) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        self.operate(|state| {
            let Some(root) = &state.parts.workspace else {
                return Ran::fatal(String::from("the pod has no workspace"));
            };
            let ran = self.cgroup(|cgroup| {
                let bound = faults.freeze_bound(outcome::FREEZE_BOUND);
                let frozen = match cgroup.freeze(bound) {
                    Ok(frozen) => frozen,
                    Err(e) => return Ran::fatal(format!("freeze the pod: {e}")),
                };
                let result = read(root.as_fd());
                match faults.thawed(frozen.thaw()) {
                    Ok(()) => Ran::new(result),
                    Err(e) => Ran::fatal(format!("thaw the pod: {e}")),
                }
            });
            ran.unwrap_or_else(|| Ran::fatal(String::from("the pod's cgroup is gone")))
        })
    }

    /// Ends the pod: kills every process first, so that a running command
    /// ends now and not at its wall limit, and takes the pod's lock only
    /// then (D5). The caller has taken the id out of its map, so this runs
    /// once.
    pub(crate) fn destroy(&self, layers: &Layers) -> Result<(), Torn> {
        self.destroying.store(true, Ordering::SeqCst);
        // A kill that fails is tried again, and reported, by the teardown.
        self.cgroup(|c| c.kill().is_ok());
        let Some(state) = lock(&self.state).take() else {
            return Ok(());
        };
        let mut parts = state.parts;
        parts.cgroup = self
            .cgroup
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        parts.services = lock(&self.services).take().unwrap_or_default();
        parts.teardown(layers)
    }
}

impl Container {
    /// The container's `/dev/null`, opened on the container's own mount of
    /// it, which is read-only: a device opens for writing all the same, and
    /// nothing else of it can be changed (ADR-045, D7). Opened anew for
    /// every descriptor, so that two services share nothing of it.
    fn null(&self) -> io::Result<OwnedFd> {
        Ok(File::options().write(true).open(self.null_path())?.into())
    }

    /// The standard input of every exec and every service: the container's
    /// `/dev/null` as [`Container::null`] opens it, read-only, so a program
    /// reads end of input and gets EBADF for a write. Not a pipe: a
    /// descendant reopens its ancestor's `/proc/<pid>/fd/0` at every Yama
    /// scope and, through an ended pipe, filled it after the reader had
    /// seen its end; through the null device the write vanishes (ADR-060,
    /// D5; measured). Not the host's `/dev/null` (ADR-045, D7).
    fn input(&self) -> io::Result<OwnedFd> {
        Ok(File::open(self.null_path())?.into())
    }

    /// The container's `/dev/null`, through its `/dev` descriptor.
    fn null_path(&self) -> String {
        format!("/proc/self/fd/{}/null", self.dev.as_raw_fd())
    }
}

/// The command's container, and the exec's spec: in the first container the
/// workspace is the working directory.
fn locate<'a>(state: &'a State, command: &Command) -> Result<(&'a Container, ExecSpec), String> {
    let (k, container) = state
        .parts
        .containers
        .iter()
        .enumerate()
        .find(|(_, c)| c.name == command.container)
        .ok_or_else(|| {
            format!(
                "the pod has no container named {:?}",
                command.container.as_str()
            )
        })?;
    let cwd = if k == 0 {
        InsidePath::new(WORKSPACE).map_err(|e| e.to_string())?
    } else {
        InsidePath::root()
    };
    let spec = ExecSpec {
        program: PathBuf::from(&command.program),
        args: command.args.iter().map(OsString::from).collect(),
        env: command
            .environment
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect(),
        cwd,
        setup_timeout: SETUP_BOUND,
    };
    Ok((container, spec))
}

#[cfg(test)]
impl Pod {
    /// The path of the pod's cgroup.
    pub(crate) fn cgroup_path(&self) -> Option<PathBuf> {
        self.cgroup(|c| c.path().to_path_buf())
    }

    /// The anchors' pids, in the order of the containers.
    pub(crate) fn anchor_pids(&self) -> Vec<i32> {
        lock(&self.state).as_ref().map_or_else(Vec::new, |state| {
            state
                .parts
                .containers
                .iter()
                .map(|container| container.anchor.pid())
                .collect()
        })
    }

    /// Makes the supervisors of the services fail, as lost ones do.
    pub(crate) fn lose_service_supervisors(&self) {
        for service in lock(&self.services).iter_mut().flatten() {
            service.child.fail_supervisor();
        }
    }

    /// Marks the pod failed for the workload, as a check that hit for it
    /// does.
    pub(crate) fn fail_for_the_workload(&self, why: &str) {
        if let Some(state) = lock(&self.state).as_mut() {
            state.failed = Some(Hit {
                why: String::from(why),
                origin: FaultOrigin::Workload,
            });
        }
    }

    /// Makes the statistics keeper fail.
    pub(crate) fn fail_keeper(&self, errno: i32) {
        self.cgroup(|c| c.fail_stats_keeper(errno));
    }

    /// Whether the pod's counts, read now, are those a check waits beside
    /// once an anchor has ended ([`Counts::group_count_due`]).
    pub(crate) fn group_count_due(&self) -> bool {
        self.counts().is_some_and(|counts| counts.group_count_due())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_app::{BrokerName, RelativePath};

    fn limits() -> PodLimits {
        PodLimits {
            memory_bytes: 1 << 30,
            processes: 16,
            cpu_millis: 1_000,
            workspace_bytes: 1 << 20,
            workspace_inodes: 1_000,
            tmp_bytes: 2 << 20,
            shm_bytes: 3 << 20,
        }
    }

    fn dependency(path: &str) -> Dependency {
        Dependency {
            source: PathBuf::from("/root/layers/1").join(path),
            path: RelativePath::parse(path).expect("a valid path"),
        }
    }

    fn broker(name: &str) -> Broker {
        Broker {
            name: BrokerName::parse(name).expect("a valid name"),
            socket: format!("/run/brokers/{name}"),
        }
    }

    /// Every mount list of a pod, of each container, with and without
    /// dependencies, brokers and the shim; the list does not depend on the
    /// phase, and a verify pod is one without brokers.
    fn every_list() -> Vec<(Vec<Mount>, usize)> {
        let dependencies = [dependency("node_modules"), dependency("a/b")];
        let brokers = [broker("sql"), broker("egress")];
        let mut lists = Vec::new();
        for first in [true, false] {
            for dependencies in [&dependencies[..], &[]] {
                for brokers in [&brokers[..], &[]] {
                    for shim in [Some(Path::new("/opt/boneli/shim")), None] {
                        let list = mounts(&ContainerMounts {
                            first,
                            limits: &limits(),
                            files: Path::new("/root/pods/1/c0"),
                            dependencies,
                            brokers,
                            shim,
                        });
                        lists.push(list.expect("a mount list"));
                    }
                }
            }
        }
        lists
    }

    /// Two requirements on #8. Before Linux 6.11 a sandboxed process can
    /// change `security.*` attributes of any file in a writable bind
    /// (ADR-045, D7; from #144), and the last unmount of a writable overlay
    /// with its upper directory on a host file system syncs all of that file
    /// system, also from a process that exits with it (from #165). So a pod
    /// has neither: its writable storage is tmpfs only (D4). These are the
    /// lists of every container's anchor; an exec and a service add procfs
    /// mounts alone (`joined_operations_mount_procfs_alone` in boneli-sys).
    #[test]
    fn no_pod_mount_is_a_writable_bind() {
        let mut binds = 0;
        for (list, _) in every_list() {
            for mount in list {
                match mount {
                    Mount::Bind {
                        writable, target, ..
                    } => {
                        assert!(!writable, "{target:?} is a writable bind");
                        binds += 1;
                    }
                    Mount::Overlay { target, .. } => panic!("{target:?} is a writable overlay"),
                    Mount::Tmpfs { .. }
                    | Mount::Proc { .. }
                    | Mount::Dev { .. }
                    | Mount::Cgroup2 { .. } => {}
                }
            }
        }
        // Three name files in each of sixteen lists, the shim in eight of
        // them, two dependencies and two brokers in four of the first
        // container's eight each: the assertion above saw all of them.
        assert_eq!(binds, 16 * 3 + 8 + 4 * 2 + 4 * 2);
    }

    #[test]
    fn only_the_first_container_has_the_workspace() {
        let (full, fill_at) = mounts(&ContainerMounts {
            first: true,
            limits: &limits(),
            files: Path::new("/f"),
            dependencies: &[dependency("a/b")],
            brokers: &[broker("sql")],
            shim: None,
        })
        .expect("a list");
        let targets = |list: &[Mount]| -> Vec<String> {
            list.iter()
                .map(|m| m.target().as_str().to_string())
                .collect()
        };
        assert_eq!(
            targets(&full[..fill_at]),
            ["/workspace", "/tmp", "/proc", "/dev"]
        );
        assert_eq!(
            targets(&full[fill_at..]),
            [
                "/etc/hosts",
                "/etc/hostname",
                "/etc/resolv.conf",
                "/workspace/a/b",
                "/run/boneli/sql.sock"
            ]
        );
        assert_eq!(
            full[0],
            Mount::Tmpfs {
                target: InsidePath::new("/workspace").expect("a path"),
                size_bytes: 1 << 20,
                inodes: Some(1_000),
                mode: 0o700,
            }
        );
        // Every user of the pod may write to `/tmp`, and remove only its own
        // there: the sticky bit, as on any host. `/dev/shm` is
        // `Mount::Dev`'s, checked inside (`tmpfs_modes_inside`).
        let tmp = Mount::Tmpfs {
            target: InsidePath::new("/tmp").expect("a path"),
            size_bytes: 2 << 20,
            inodes: None,
            mode: 0o1777,
        };
        assert_eq!(full[1], tmp);
        assert_eq!(
            full[3],
            Mount::Dev {
                target: InsidePath::new("/dev").expect("a path"),
                shm_size_bytes: 3 << 20,
            }
        );
        let (other, fill_at) = mounts(&ContainerMounts {
            first: false,
            limits: &limits(),
            files: Path::new("/f"),
            dependencies: &[dependency("a/b")],
            brokers: &[broker("sql")],
            shim: None,
        })
        .expect("a list");
        assert_eq!(targets(&other[..fill_at]), ["/tmp", "/proc", "/dev"]);
        assert_eq!(other[0], tmp);
        assert_eq!(
            targets(&other[fill_at..]),
            ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"]
        );
    }

    /// The shim (ADR-050) is bound read-only at `/run/boneli/shim` in every
    /// container, after the fill point like every bind; a broker named
    /// `shim` gets `/run/boneli/shim.sock` next to it, and the top layer has
    /// a mount point for each.
    #[test]
    fn the_shim_is_bound_read_only_in_every_container() {
        assert_eq!(SHIM_PATH, format!("{BROKER_DIR}/shim"));
        let shim = Path::new("/opt/boneli/shim");
        let brokers = [broker("shim")];
        for first in [true, false] {
            let (list, fill_at) = mounts(&ContainerMounts {
                first,
                limits: &limits(),
                files: Path::new("/f"),
                dependencies: &[],
                brokers: &brokers,
                shim: Some(shim),
            })
            .expect("a list");
            let binds: Vec<(&Path, &str, bool)> = list[fill_at..]
                .iter()
                .filter_map(|m| match m {
                    Mount::Bind {
                        source,
                        target,
                        writable,
                    } => Some((source.as_path(), target.as_str(), *writable)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                binds.len(),
                list.len() - fill_at,
                "only binds after the fill point"
            );
            assert!(
                binds.contains(&(shim, "/run/boneli/shim", false)),
                "first {first}: {binds:?}"
            );
            let socket = (
                Path::new("/run/brokers/shim"),
                "/run/boneli/shim.sock",
                false,
            );
            assert_eq!(binds.contains(&socket), first, "first {first}: {binds:?}");
            assert!(
                !list[..fill_at]
                    .iter()
                    .any(|m| m.target().as_str().starts_with(BROKER_DIR)),
                "nothing of /run/boneli before the fill point"
            );
        }
        // The mount points, in the first container and in another one.
        let dir = std::env::current_exe()
            .expect("current_exe")
            .parent()
            .expect("its directory")
            .join(format!("bslp-top-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("mkdir");
        for (k, first) in [(0, true), (1, false)] {
            let top = dir.join(format!("top{k}"));
            make_top(&top, first, &brokers, true).expect("a top layer");
            assert!(top.join("run/boneli/shim").is_file(), "{k}");
            assert_eq!(top.join("run/boneli/shim.sock").is_file(), first, "{k}");
            let none = dir.join(format!("none{k}"));
            make_top(&none, first, &[], false).expect("a top layer");
            assert!(!none.join("run").exists(), "{k}: no /run without either");
        }
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn container_roots_have_two_layers_at_least() {
        let top = PathBuf::from("/pods/1/c0/top");
        for image in [
            vec![PathBuf::from("/usr")],
            vec![PathBuf::from("/a"), PathBuf::from("/b")],
        ] {
            let layers = root_layers(image.clone(), top.clone());
            assert_eq!(layers.len(), image.len() + 1);
            assert_eq!(layers.last(), Some(&top), "the pod's own on top");
        }
    }

    #[test]
    fn layer_lists_are_bounded() {
        let layer = PathBuf::from("/usr");
        assert!(check_layers(&[]).is_err());
        assert_eq!(check_layers(&vec![layer.clone(); 162]), Ok(()));
        assert!(check_layers(&vec![layer.clone(); 163]).is_err());
        for (k, bad) in ["usr", "", "/usr/../usr", "/usr/."].into_iter().enumerate() {
            let why = check_layers(&[layer.clone(), PathBuf::from(bad)]);
            // `/usr/.` compares equal to `/usr` as a path.
            if k == 3 {
                continue;
            }
            assert!(
                why.as_ref().is_err_and(|e| e.contains("layer 1")),
                "{bad:?}: {why:?}"
            );
        }
    }

    /// Whose a failed copy-in is (ADR-087): the source tree's content and
    /// the limits the caller set are the workload's; the adapter's target
    /// and every other I/O error the host's (review run 1 of #317, finding
    /// 5).
    #[test]
    fn copy_in_origins() {
        use FaultOrigin::{Host, Workload};
        use boneli_workspace::{DirectoryProblem, Item};
        use std::io::{Error, ErrorKind};
        let io = |kind: ErrorKind| MaterializeError::Io(Some(Item::Entry(0)), Error::from(kind));
        let raw = |errno: i32| MaterializeError::Io(None, Error::from_raw_os_error(errno));
        let rows = [
            (MaterializeError::Metadata(Item::Entry(0)), Workload),
            (MaterializeError::AtGitlink(Item::Entry(0)), Workload),
            (
                MaterializeError::GitlinkBeneathEntry(Item::Gitlink(0)),
                Workload,
            ),
            (MaterializeError::TooManyNodes { max: 1 }, Workload),
            (io(ErrorKind::StorageFull), Workload),
            (io(ErrorKind::QuotaExceeded), Workload),
            (io(ErrorKind::InvalidFilename), Workload),
            // ENOSPC, EDQUOT and ENAMETOOLONG as the kernel gives them.
            (raw(28), Workload),
            (raw(122), Workload),
            (raw(36), Workload),
            (MaterializeError::NotADirectory(Item::Entry(0)), Host),
            (
                MaterializeError::Directory(DirectoryProblem::NotEmpty),
                Host,
            ),
            (
                MaterializeError::Directory(DirectoryProblem::NotADirectory),
                Host,
            ),
            // EMFILE, ENFILE, ENOMEM, EIO, EACCES.
            (raw(24), Host),
            (raw(23), Host),
            (raw(12), Host),
            (raw(5), Host),
            (raw(13), Host),
        ];
        for (error, origin) in rows {
            assert_eq!(copy_in_origin(&error), origin, "{error:?}");
        }
    }

    /// A copy-in into a target that is not empty fails on the adapter's own
    /// directory: the host's, not the workspace's (finding 5).
    #[test]
    fn copy_in_to_a_taken_target_is_the_hosts() {
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .join(format!("bsl-copy-in-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("create the target");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::fs::write(dir.join("left"), b"x").expect("a file in the target");
        let target = std::fs::File::open(&dir).expect("open the target");
        let got = copy_in(&Workspace::new(), &[], target.as_fd());
        std::fs::remove_dir_all(&dir).expect("remove the target");
        let refused = got.expect_err("the target is not empty");
        assert_eq!(refused.origin, FaultOrigin::Host, "{}", refused.why);
        assert!(refused.why.contains("not empty"), "{}", refused.why);
    }
}
