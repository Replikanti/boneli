//! [`MemorySandbox`]: the `Sandbox` port in memory.
//!
//! A pod is a workspace map, the files its programs wrote outside the
//! workspace (per container), and the layers it mounts. The workspace is
//! copied in from and exported to [`MemoryGit`](crate::MemoryGit)'s
//! snapshot format ([`pack_tree`]), which holds files only: an export of a
//! workspace with a symlink in it is `Failed`, never a tree with the link
//! dropped. The workspace sits at [`WORKSPACE`] in the first container;
//! a command in another container writes nothing into it.
//!
//! Writes replace and never follow: a write at a path removes what lay
//! beneath it and turns every file, symlink or skipped node at a parent
//! into a directory, so the map stays a tree. A skipped node
//! ([`Write::Skipped`]) is what the Linux export skips, an empty directory,
//! a FIFO, a socket or a device: the export leaves it out and
//! `export_with_skipped` lists it (ADR-089). `copy_out` refuses a symlink at the
//! path or at a parent (ADR-004, D11) and a path beneath a mounted
//! dependency, which is not part of the workspace (ADR-042, D5).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boneli_app::{
    Command, ContainerName, ExecResult, ExitStatus, FaultOrigin, LayerRef, Limits, Phase, Refusal,
    Refusals, RelativePath, Sandbox, SandboxError, SandboxId, SandboxSpec, ServiceRefusals,
    SkippedKind, SkippedNode, TreePath, WorkspaceExport, overlapping_paths,
};

use crate::git::{Tree, pack_tree, unpack_tree};
use crate::lock;

/// Where the workspace is in the first container.
pub const WORKSPACE: &str = "/workspace";

/// What a [`Program`] writes at a workspace path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// A file with this content.
    File(Vec<u8>),
    /// A symlink with this target, kept as written.
    Symlink(Vec<u8>),
    /// A node the export skips and `export_with_skipped` lists (ADR-089,
    /// D1). An `EmptyDirectory` is a directory with nothing in it; a later
    /// write beneath any skipped node replaces it with a directory, as it
    /// does a file at a parent. A seal copies none of them.
    Skipped(SkippedKind),
}

/// A scripted program of a [`MemorySandbox`]: what running it returns and
/// what it changes in the sandbox it runs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The name a [`Command`] calls it by.
    pub name: String,
    /// The arguments it is called with; with others it is another program,
    /// or none.
    pub args: Vec<String>,
    /// What a run returns; its refusals are what a service's record holds
    /// from the start on.
    pub result: ExecResult,
    /// How long a run takes, in milliseconds. Nothing sleeps: an `exec`
    /// whose `wall_ms` is below it ends `TimedOut`, with the rest of
    /// [`Program::result`] and every effect as scripted.
    pub runs_ms: u64,
    /// What a run writes into the workspace, in order; a later write to
    /// the same path replaces the earlier one. Only a run in the first
    /// container reaches the workspace, and a write beneath a mounted
    /// dependency is dropped, because the mount is read-only.
    pub writes: Vec<(RelativePath, Write)>,
    /// Files a run writes outside the workspace, in the container it runs
    /// in, by absolute path; applied before `writes`.
    pub outside: Vec<(String, Vec<u8>)>,
    /// Files a run copies, from an absolute path in the container it runs
    /// in (a mounted dependency under [`WORKSPACE`] included) to a
    /// workspace path; applied after `writes`. A source that is not a
    /// file copies nothing.
    pub copies: Vec<(String, RelativePath)>,
    /// What a run makes the services of its container be refused, by the
    /// program and arguments they were started with: the entries their
    /// records hold from then on.
    pub provokes: Vec<(String, Vec<String>, Vec<Refusal>)>,
    /// The services of its container that a run ends, by the program and
    /// arguments they were started with. Their records stay, and the pod
    /// fails, as the Linux adapter's does when a service dies.
    pub ends: Vec<(String, Vec<String>)>,
}

/// A started service.
#[derive(Debug)]
struct Service {
    command: Command,
    refusals: Refusals,
}

/// A live pod.
#[derive(Debug)]
struct Pod {
    spec: SandboxSpec,
    workspace: BTreeMap<TreePath, Write>,
    /// Files outside the workspace, by container and absolute path.
    outside: BTreeMap<(ContainerName, String), Vec<u8>>,
    /// The mounted dependency paths.
    mounts: Vec<TreePath>,
    /// Every service, in the order of the starts.
    services: Vec<Service>,
    /// Why the pod failed, once it has: a service's recorder was lost, or a
    /// service ended.
    failed: Option<(&'static str, FaultOrigin)>,
}

/// A sealed layer: its paths and what lay beneath them.
#[derive(Debug)]
struct Layer {
    paths: Vec<TreePath>,
    nodes: BTreeMap<TreePath, Write>,
}

#[derive(Debug, Default)]
struct State {
    /// The number of the next sandbox handle, starting at 1; never reused.
    next: u64,
    /// The number of the next layer handle, starting at 1; never reused.
    next_layer: u64,
    sandboxes: BTreeMap<SandboxId, Pod>,
    layers: BTreeMap<LayerRef, Layer>,
    commands: Vec<(SandboxId, Command)>,
}

/// A `Sandbox` that runs scripted [`Program`]s. Every sandbox has its own
/// workspace map; handles are `sandbox-<n>` and `layer-<n>` from counters
/// starting at 1, so a handle is never issued twice. A program the script
/// does not name exits with code 127 and the error output `program not
/// found`, as a shell does. It checks what needs no real process: the spec
/// through [`SandboxSpec::check`], the workspace format, the layers and
/// their paths, the workspace's inodes, the phase of a seal, and the output
/// cap and the wall limit of an exec, the latter against
/// [`Program::runs_ms`]. A pod whose service recorders were lost
/// ([`MemorySandbox::lose_recorders`]), or one of whose services ended
/// ([`Program::ends`]), fails every operation but `service_refusals` and
/// `destroy`.
#[derive(Debug, Default)]
pub struct MemorySandbox {
    /// By name and arguments.
    programs: BTreeMap<(String, Vec<String>), Program>,
    state: Mutex<State>,
}

fn failed(detail: String, origin: FaultOrigin) -> SandboxError {
    SandboxError::Failed { detail, origin }
}

/// The adapter's own refusal, or the caller's: the host's (ADR-087).
fn host(detail: String) -> SandboxError {
    failed(detail, FaultOrigin::Host)
}

/// What the workload asked for or left does not fit: the workload's
/// (ADR-087), as the Linux adapter judges the same refusal.
fn workload(detail: String) -> SandboxError {
    failed(detail, FaultOrigin::Workload)
}

/// Whether `inner` lies strictly beneath `outer`.
fn beneath(inner: &TreePath, outer: &TreePath) -> bool {
    inner
        .as_bytes()
        .strip_prefix(outer.as_bytes())
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

/// Every proper parent of `path`, the shortest first.
fn parents(path: &TreePath) -> Vec<TreePath> {
    let bytes = path.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .filter_map(|(k, _)| TreePath::parse(&bytes[..k]).ok())
        .collect()
}

/// Writes `node` at `path`, replacing what lay beneath it and every file
/// or symlink at a parent.
fn put(workspace: &mut BTreeMap<TreePath, Write>, path: TreePath, node: Write) {
    workspace.retain(|p, _| !beneath(p, &path));
    for parent in parents(&path) {
        workspace.remove(&parent);
    }
    workspace.insert(path, node);
}

/// Shows a path for a failure detail, escaped where it is not UTF-8.
fn show(path: &TreePath) -> String {
    path.as_bytes().escape_ascii().to_string()
}

impl Pod {
    /// The mount that `path` is or lies beneath.
    fn mount_of(&self, path: &TreePath) -> Option<&TreePath> {
        self.mounts.iter().find(|m| *m == path || beneath(path, m))
    }

    fn first(&self) -> &ContainerName {
        &self.spec.containers[0].name
    }

    fn has(&self, container: &ContainerName) -> bool {
        self.spec.containers.iter().any(|c| c.name == *container)
    }

    /// What sits at an absolute path of `container`, mounted layers
    /// included; no symlink is followed.
    fn lookup(
        &self,
        layers: &BTreeMap<LayerRef, Layer>,
        container: &ContainerName,
        path: &str,
    ) -> Option<Write> {
        let in_workspace = (container == self.first())
            .then(|| path.strip_prefix(WORKSPACE)?.strip_prefix('/'))
            .flatten();
        let Some(relative) = in_workspace else {
            return self
                .outside
                .get(&(container.clone(), String::from(path)))
                .cloned()
                .map(Write::File);
        };
        let tree_path = TreePath::parse(relative.as_bytes()).ok()?;
        if self.mount_of(&tree_path).is_some() {
            return self
                .spec
                .dependencies
                .iter()
                .filter_map(|l| layers.get(l))
                .find_map(|layer| layer.nodes.get(&tree_path).cloned());
        }
        self.workspace.get(&tree_path).cloned()
    }

    /// A workspace write of a run in `container`: dropped in any other
    /// container and beneath a read-only mount.
    fn write(&mut self, container: &ContainerName, path: TreePath, node: Write) {
        if container == self.first() && self.mount_of(&path).is_none() {
            put(&mut self.workspace, path, node);
        }
    }

    /// The first symlink or file at a parent of `path`.
    fn blocked_parent(&self, path: &TreePath) -> Option<(TreePath, &Write)> {
        parents(path)
            .into_iter()
            .find_map(|p| self.workspace.get(&p).map(|node| (p, node)))
    }
}

impl MemorySandbox {
    /// A sandbox that knows these programs; of two with the same name and
    /// arguments, the later one counts.
    pub fn new(programs: Vec<Program>) -> MemorySandbox {
        MemorySandbox {
            programs: programs
                .into_iter()
                .map(|p| ((p.name.clone(), p.args.clone()), p))
                .collect(),
            state: Mutex::new(State {
                next: 1,
                next_layer: 1,
                ..State::default()
            }),
        }
    }

    /// Every command run or started so far and the sandbox it ran in, in
    /// order.
    pub fn commands(&self) -> Vec<(SandboxId, Command)> {
        lock(&self.state).commands.clone()
    }

    /// What sits at an absolute path of a live sandbox's first container:
    /// a workspace or dependency entry under [`WORKSPACE`], a file a
    /// program wrote elsewhere; `None` for nothing. No symlink is
    /// followed. For tests that look at what a program left, as
    /// [`MemorySandbox::commands`] shows what ran.
    pub fn entry(&self, id: &SandboxId, path: &str) -> Option<Write> {
        let state = lock(&self.state);
        let pod = state.sandboxes.get(id)?;
        pod.lookup(&state.layers, pod.first(), path)
    }

    /// Makes the recorders of a live sandbox's services stop early, as a
    /// lost seccomp supervisor does: their records keep what they hold and
    /// are incomplete, and the pod fails, as the Linux adapter's does
    /// (ADR-042, D8 and D10). A sandbox without services, or one that is not
    /// there, is left as it is. For tests.
    pub fn lose_recorders(&self, id: &SandboxId) {
        if let Some(pod) = lock(&self.state).sandboxes.get_mut(id) {
            for service in &mut pod.services {
                service.refusals.complete = false;
                pod.failed = Some((
                    "the recorder of a service's refused calls stopped early",
                    FaultOrigin::Host,
                ));
            }
        }
    }

    /// The workspace of `pod` in the snapshot format: its files, its
    /// skipped nodes left out, and `Failed` for a symlink, which the format
    /// cannot carry.
    fn exported(pod: &Pod) -> Result<Vec<u8>, SandboxError> {
        let mut tree = Tree::new();
        for (path, node) in &pod.workspace {
            match node {
                Write::File(content) => {
                    tree.insert(path.clone(), content.clone());
                }
                Write::Symlink(_) => {
                    return Err(workload(format!(
                        "{} is a symlink, which the in-memory snapshot format cannot carry",
                        show(path)
                    )));
                }
                Write::Skipped(_) => {}
            }
        }
        Ok(pack_tree(&tree))
    }

    /// The live pod, if it has not failed.
    fn live<'a>(state: &'a State, id: &SandboxId) -> Result<&'a Pod, SandboxError> {
        let pod = state
            .sandboxes
            .get(id)
            .ok_or(SandboxError::UnknownSandbox)?;
        if let Some((why, origin)) = pod.failed {
            return Err(failed(String::from(why), origin));
        }
        Ok(pod)
    }

    /// Runs a program's effects and returns it, for `exec` and `start`;
    /// `None` for a program the script does not name.
    fn run(&self, state: &mut State, id: &SandboxId, command: &Command) -> Option<&Program> {
        let program = self
            .programs
            .get(&(command.program.clone(), command.args.clone()))?;
        let State {
            sandboxes, layers, ..
        } = state;
        let pod = sandboxes.get_mut(id)?;
        let container = &command.container;
        for (path, content) in &program.outside {
            pod.outside
                .insert((container.clone(), path.clone()), content.clone());
        }
        for (path, node) in &program.writes {
            pod.write(container, TreePath::from(path), node.clone());
        }
        for (source, target) in &program.copies {
            if let Some(Write::File(content)) = pod.lookup(layers, container, source) {
                pod.write(container, TreePath::from(target), Write::File(content));
            }
        }
        let named = |started: &Command, name: &str, args: &[String]| {
            started.container == *container && started.program == name && started.args == args
        };
        for (name, args, entries) in &program.provokes {
            for service in &mut pod.services {
                if named(&service.command, name, args) {
                    service.refusals.entries = entries.clone();
                }
            }
        }
        for (name, args) in &program.ends {
            if pod.services.iter().any(|s| named(&s.command, name, args)) {
                // A service the caller started: the workload's (ADR-087).
                pod.failed = Some(("a service ended", FaultOrigin::Workload));
            }
        }
        Some(program)
    }

    /// The live pod and the command's container, or why not.
    fn check_command(state: &State, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        let pod = Self::live(state, id)?;
        if !pod.has(&command.container) {
            return Err(host(format!(
                "the pod has no container named {:?}",
                command.container.as_str()
            )));
        }
        Ok(())
    }

    /// Everything `create` checks after the spec: the workspace, the
    /// layers and their paths, and the inodes. Returns the workspace and
    /// the mount paths.
    fn admit(
        state: &State,
        spec: &SandboxSpec,
    ) -> Result<(BTreeMap<TreePath, Write>, Vec<TreePath>), SandboxError> {
        let tree = unpack_tree(spec.workspace.as_bytes())
            .map_err(|e| host(format!("the workspace: {e}")))?;
        let mut mounts = Vec::new();
        for layer in &spec.dependencies {
            let known = state.layers.get(layer).ok_or_else(|| {
                host(format!(
                    "the layer {:?} is unknown or released",
                    layer.as_str()
                ))
            })?;
            mounts.extend(known.paths.iter().cloned());
        }
        for (k, a) in mounts.iter().enumerate() {
            if let Some(b) = mounts[k + 1..]
                .iter()
                .find(|b| a == *b || beneath(a, b) || beneath(b, a))
            {
                return Err(workload(format!(
                    "the dependency paths {} and {} overlap",
                    show(a),
                    show(b)
                )));
            }
        }
        for mount in &mounts {
            if let Some(file) = tree
                .keys()
                .find(|p| *p == mount || beneath(p, mount) || beneath(mount, p))
            {
                return Err(workload(format!(
                    "the dependency path {} overlaps the workspace file {}: the mount would \
                     hide it",
                    show(mount),
                    show(file)
                )));
            }
        }
        // Every file, every directory and every mount point, and the root.
        let mut nodes: BTreeSet<TreePath> = BTreeSet::new();
        for path in tree.keys().chain(&mounts) {
            nodes.insert(path.clone());
            nodes.extend(parents(path));
        }
        let inodes = u64::try_from(nodes.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if inodes > spec.limits.workspace_inodes {
            return Err(workload(format!(
                "the workspace needs {inodes} inodes, workspace_inodes is {}",
                spec.limits.workspace_inodes
            )));
        }
        let workspace = tree
            .into_iter()
            .map(|(path, content)| (path, Write::File(content)))
            .collect();
        Ok((workspace, mounts))
    }
}

/// The stream of `result` that carries more than `cap` bytes.
fn over_cap(result: &ExecResult, cap: u64) -> Option<&'static str> {
    let over = |stream: &[u8]| u64::try_from(stream.len()).map_or(true, |n| n > cap);
    if over(&result.stdout) {
        Some("standard output")
    } else if over(&result.stderr) {
        Some("error output")
    } else {
        None
    }
}

impl Sandbox for MemorySandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        spec.check()
            .map_err(|problem| failed(problem.to_string(), problem.origin()))?;
        let mut state = lock(&self.state);
        let (workspace, mounts) = Self::admit(&state, spec)?;
        let n = state.next;
        state.next = n.saturating_add(1);
        let id = SandboxId::new(format!("sandbox-{n}"));
        state.sandboxes.insert(
            id.clone(),
            Pod {
                spec: spec.clone(),
                workspace,
                outside: BTreeMap::new(),
                mounts,
                services: Vec::new(),
                failed: None,
            },
        );
        Ok(id)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let mut state = lock(&self.state);
        Self::check_command(&state, id, command)?;
        let result = match self.run(&mut state, id, command) {
            Some(program) if program.runs_ms > limits.wall_ms => ExecResult {
                status: ExitStatus::TimedOut,
                ..program.result.clone()
            },
            Some(program) => program.result.clone(),
            None => ExecResult {
                status: ExitStatus::Code(127),
                stdout: Vec::new(),
                stderr: b"program not found".to_vec(),
                refusals: Refusals::none(),
                throttled: false,
            },
        };
        state.commands.push((id.clone(), command.clone()));
        match over_cap(&result, limits.output_bytes) {
            Some(stream) => Err(workload(format!(
                "the command's {stream} passed output_bytes {}; it was killed",
                limits.output_bytes
            ))),
            None => Ok(result),
        }
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        let mut state = lock(&self.state);
        Self::check_command(&state, id, command)?;
        let ran = self.run(&mut state, id, command);
        state.commands.push((id.clone(), command.clone()));
        let Some(program) = ran else {
            return Err(workload(format!(
                "the service {:?} exited at once: program not found",
                command.program
            )));
        };
        let pod = state
            .sandboxes
            .get_mut(id)
            .ok_or(SandboxError::UnknownSandbox)?;
        pod.services.push(Service {
            command: command.clone(),
            refusals: program.result.refusals.clone(),
        });
        Ok(())
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        lock(&self.state)
            .sandboxes
            .get(id)
            .map(|pod| {
                pod.services
                    .iter()
                    .map(|service| ServiceRefusals {
                        container: service.command.container.clone(),
                        program: service.command.program.clone(),
                        refusals: service.refusals.clone(),
                    })
                    .collect()
            })
            .ok_or(SandboxError::UnknownSandbox)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        let state = lock(&self.state);
        let pod = Self::live(&state, id)?;
        let path = TreePath::from(path);
        if let Some(mount) = pod.mount_of(&path) {
            return Err(workload(format!(
                "{} is beneath the dependency mount at {}, which is not part of the workspace",
                show(&path),
                show(mount)
            )));
        }
        match pod.blocked_parent(&path) {
            Some((parent, Write::Symlink(_))) => {
                return Err(workload(format!(
                    "the parent {} of {} is a symlink, which copy_out does not follow",
                    show(&parent),
                    show(&path)
                )));
            }
            Some((_, Write::File(_) | Write::Skipped(_))) => return Err(SandboxError::NotFound),
            None => {}
        }
        match pod.workspace.get(&path) {
            Some(Write::File(content)) => Ok(content.clone()),
            Some(Write::Symlink(_)) => Err(workload(format!(
                "{} is a symlink, which copy_out does not follow",
                show(&path)
            ))),
            Some(Write::Skipped(SkippedKind::EmptyDirectory)) | None => Err(SandboxError::NotFound),
            Some(Write::Skipped(kind)) => Err(workload(format!(
                "{} is a {kind:?}, not a file",
                show(&path)
            ))),
        }
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        let state = lock(&self.state);
        Self::exported(Self::live(&state, id)?)
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        let state = lock(&self.state);
        let pod = Self::live(&state, id)?;
        // A write beneath a skipped node removes it, so every listed
        // empty directory holds nothing.
        let mut skipped: Vec<SkippedNode> = pod
            .workspace
            .iter()
            .filter_map(|(path, node)| match node {
                Write::Skipped(kind) => Some(SkippedNode {
                    path: path.clone(),
                    kind: *kind,
                }),
                Write::File(_) | Write::Symlink(_) => None,
            })
            .collect();
        skipped.sort_by(SkippedNode::tree_cmp);
        Ok(WorkspaceExport {
            workspace: Self::exported(pod)?,
            skipped,
        })
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        let mut state = lock(&self.state);
        let pod = Self::live(&state, id)?;
        if pod.spec.phase != Phase::Prepare {
            return Err(host(format!(
                "only a Prepare sandbox can be sealed, this one is {:?}",
                pod.spec.phase
            )));
        }
        if paths.is_empty() {
            return Err(workload(String::from("a seal needs at least one path")));
        }
        if let Some((a, b)) = overlapping_paths(paths) {
            return Err(workload(format!(
                "the paths {:?} and {:?} overlap",
                a.as_str(),
                b.as_str()
            )));
        }
        let mut layer = Layer {
            paths: Vec::new(),
            nodes: BTreeMap::new(),
        };
        for path in paths {
            let path = TreePath::from(path);
            if pod.blocked_parent(&path).is_some() || pod.workspace.contains_key(&path) {
                return Err(workload(format!(
                    "{} or one of its parents is not a directory",
                    show(&path)
                )));
            }
            let before = layer.nodes.len();
            // A seal copies files and symlinks only (ADR-042, D6).
            layer.nodes.extend(
                pod.workspace
                    .iter()
                    .filter(|(p, node)| beneath(p, &path) && !matches!(node, Write::Skipped(_)))
                    .map(|(p, node)| (p.clone(), node.clone())),
            );
            if layer.nodes.len() == before {
                return Err(workload(format!(
                    "the workspace has no directory {}",
                    show(&path)
                )));
            }
            layer.paths.push(path);
        }
        let n = state.next_layer;
        state.next_layer = n.saturating_add(1);
        let reference = LayerRef::new(format!("layer-{n}"));
        state.layers.insert(reference.clone(), layer);
        Ok(reference)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        let mut state = lock(&self.state);
        if !state.layers.contains_key(layer) {
            return Err(host(format!(
                "the layer {:?} is unknown or released",
                layer.as_str()
            )));
        }
        if let Some((id, _)) = state
            .sandboxes
            .iter()
            .find(|(_, pod)| pod.spec.dependencies.contains(layer))
        {
            return Err(host(format!(
                "the layer {:?} is mounted by {:?}",
                layer.as_str(),
                id.as_str()
            )));
        }
        state.layers.remove(layer);
        Ok(())
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        match lock(&self.state).sandboxes.remove(id) {
            Some(_) => Ok(()),
            None => Err(SandboxError::UnknownSandbox),
        }
    }
}
