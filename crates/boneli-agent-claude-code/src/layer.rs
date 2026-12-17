//! The Claude Code binary as a sealed layer (ADR-053, D5).
//!
//! [`prepare_binary`] checks the bytes against their [`Pin`], builds a
//! workspace that holds them as the executable at [`BINARY_PATH`] next to
//! Claude Code's constant configuration ([`binary_tree`]), creates a
//! `Prepare` pod from it, seals [`BINARY_DIR`] and destroys the pod. Every
//! agent pod mounts the layer read-only at `/workspace/.boneli-claude-code`,
//! so the bytes that run are the bytes that were hashed, with no window
//! between check and use; the configuration directory, claude's `HOME`
//! and the file `CLAUDE_ENV_FILE` names are on the same read-only mount, so
//! nothing in the pod can write them; and the export skips the mount
//! (ADR-042, D5), so none of it enters a diff. #32 calls it once per runner
//! start.

use std::fmt;

use boneli_app::{
    ContainerName, ContainerSpec, LayerRef, Phase, PodLimits, RelativePath, RootfsRef, Sandbox,
    SandboxError, SandboxSpec, TreePath, TreePathProblem, WorkspaceBytes,
};
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, PathRule, Workspace};

use crate::invocation::{CLAUDE_JSON, ENV_INDIRECTION, USER_SETTINGS_JSON};
use crate::pin::{Pin, PinProblem};

/// The workspace directory the layer seals; a repository that holds it
/// cannot be worked on, because the mount would hide it (`create` fails).
pub const BINARY_DIR: &str = ".boneli-claude-code";

/// The binary's path in the workspace.
pub const BINARY_PATH: &str = ".boneli-claude-code/claude";

/// Claude Code's `.claude.json` in the workspace: [`CLAUDE_JSON`], so
/// claude finds one and does not try to create it.
pub const CLAUDE_JSON_PATH: &str = ".boneli-claude-code/config/.claude.json";

/// The user settings file in the workspace: [`USER_SETTINGS_JSON`].
pub const SETTINGS_PATH: &str = ".boneli-claude-code/config/settings.json";

/// An empty file that makes claude's `HOME` a directory of the layer: the
/// workspace format holds no empty directory (ADR-042, D1).
pub const HOME_ANCHOR_PATH: &str = ".boneli-claude-code/home/.boneli";

/// The file `CLAUDE_ENV_FILE` names, in the workspace: [`ENV_INDIRECTION`].
pub const ENV_INDIRECTION_FILE: &str = ".boneli-claude-code/workload-env.sh";

/// The sealed tree, in byte order of the paths: the binary, then the
/// constants every agent pod reads from the layer (ADR-053, D5).
pub fn binary_tree(binary: Vec<u8>) -> Vec<(&'static str, Kind, Vec<u8>)> {
    vec![
        (BINARY_PATH, Kind::Executable, binary),
        (
            CLAUDE_JSON_PATH,
            Kind::File,
            CLAUDE_JSON.as_bytes().to_vec(),
        ),
        (
            SETTINGS_PATH,
            Kind::File,
            USER_SETTINGS_JSON.as_bytes().to_vec(),
        ),
        (HOME_ANCHOR_PATH, Kind::File, Vec::new()),
        (
            ENV_INDIRECTION_FILE,
            Kind::File,
            ENV_INDIRECTION.as_bytes().to_vec(),
        ),
    ]
}

/// The binary's absolute path in an agent pod: the workspace is
/// `/workspace` in the first container (ADR-042, D4).
pub const BINARY_PROGRAM: &str = "/workspace/.boneli-claude-code/claude";

/// What the prepare pod is made of, besides the binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinarySpec {
    /// The root filesystem of the prepare pod's one container. Nothing
    /// runs in it; any image the store holds will do.
    pub rootfs: RootfsRef,
    /// The pod's user, as in the agent pods.
    pub user: u32,
}

/// The sealed binary: the layer every agent pod mounts, and the program
/// the shim starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryLayer {
    /// The layer.
    pub layer: LayerRef,
    /// The binary in the pod, [`BINARY_PROGRAM`].
    pub program: String,
}

/// Why no layer was made. A sandbox error names its step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrepareError {
    /// The bytes are not the pinned binary; no pod was created.
    Pin(PinProblem),
    /// The workspace could not be built from the binary.
    Workspace(String),
    /// `create` failed.
    Create(SandboxError),
    /// `seal` failed; the pod was destroyed, or `destroy` failed too.
    Seal {
        /// The seal's error.
        error: SandboxError,
        /// The destroy's error, if it failed as well.
        destroy: Option<SandboxError>,
    },
    /// `destroy` failed after the seal; the layer was released, or
    /// `release` failed too.
    Destroy {
        /// The destroy's error.
        error: SandboxError,
        /// The release's error, if it failed as well.
        release: Option<SandboxError>,
    },
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrepareError::Pin(problem) => write!(f, "the Claude Code binary: {problem}"),
            PrepareError::Workspace(detail) => {
                write!(f, "the binary's workspace: {detail}")
            }
            PrepareError::Create(error) => write!(f, "creating the prepare pod: {error}"),
            PrepareError::Seal { error, destroy } => {
                write!(f, "sealing the binary: {error}")?;
                if let Some(destroy) = destroy {
                    write!(f, "; destroying the prepare pod: {destroy}")?;
                }
                Ok(())
            }
            PrepareError::Destroy { error, release } => {
                write!(f, "destroying the prepare pod: {error}")?;
                if let Some(release) = release {
                    write!(f, "; releasing the layer: {release}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for PrepareError {}

/// The tree path rule of ADR-018, the workspace's (ADR-042, D1).
pub(crate) struct TreeRule;

impl PathRule for TreeRule {
    type Path = TreePath;
    type Problem = TreePathProblem;

    fn check(path: &[u8]) -> Result<TreePath, TreePathProblem> {
        TreePath::parse(path)
    }

    fn is_metadata(path: &[u8]) -> bool {
        // A path the rule refuses is no entry's path; were it asked, it
        // counts as metadata, which fails closed.
        TreePath::parse(path).map_or(true, |p| p.is_repository_metadata())
    }

    fn bytes(path: &TreePath) -> &[u8] {
        path.as_bytes()
    }
}

/// The room the workspace gets beyond the binary: 1 MiB for the page
/// rounding of the binary, the four small files of [`binary_tree`] (at
/// most one 4,096-byte page each, their content is under 200 bytes) and
/// the directories' own pages, 16 KiB and a few pages in all.
pub const WORKSPACE_SLACK: u64 = 1 << 20;

/// The smallest `/tmp` and `/dev/shm`: one page of 4,096 bytes, what the
/// kernel rounds a tmpfs of 1 byte up to; nothing runs in the pod.
pub const PREPARE_TMP_BYTES: u64 = 4_096;

/// The prepare pod's inodes: the nodes of [`binary_tree`] are 9 (the
/// root, [`BINARY_DIR`], the binary, `config` with its two files, `home`
/// with its anchor, and the indirection file), doubled because a host
/// that labels files (SELinux) charges each label to the same budget, at
/// most one inode's worth each (ADR-042, D4, "Known limit": 12 nodes
/// needed 14 on the dev host).
pub const PREPARE_INODES: u64 = 18;

/// The prepare pod's limits for a binary of `size` bytes: the workspace
/// holds the binary ([`WORKSPACE_SLACK`] more), everything else is the
/// smallest a pod of one container accepts (`PodLimits::check`): memory
/// for the memory file systems only (the copy-in is charged to the
/// runner, ADR-042 D4), one anchor plus two tasks for an exec, and the CPU
/// floor.
pub fn prepare_limits(size: u64) -> PodLimits {
    let workspace_bytes = size.saturating_add(WORKSPACE_SLACK);
    PodLimits {
        memory_bytes: workspace_bytes.saturating_add(2 * PREPARE_TMP_BYTES),
        processes: 3,
        cpu_millis: PodLimits::MIN_CPU_MILLIS,
        workspace_bytes,
        workspace_inodes: PREPARE_INODES,
        tmp_bytes: PREPARE_TMP_BYTES,
        shm_bytes: PREPARE_TMP_BYTES,
    }
}

/// Checks `bytes` against `pin`, then seals them as the layer every agent
/// pod mounts: a `Prepare` pod from a workspace that holds them as the
/// executable at [`BINARY_PATH`] and the constants of [`binary_tree`],
/// sealed at [`BINARY_DIR`], destroyed whatever the seal did. The bytes are
/// moved into the workspace, so the runner holds them twice at most: once
/// as the file and once encoded.
pub fn prepare_binary(
    sandbox: &dyn Sandbox,
    spec: &BinarySpec,
    bytes: Vec<u8>,
    pin: &Pin,
) -> Result<BinaryLayer, PrepareError> {
    pin.check(&bytes).map_err(PrepareError::Pin)?;
    let size = pin.size;
    // Constants, valid under their rules: a failure here is a bug, and it
    // fails before any pod exists.
    let mut entries = Vec::new();
    for (path, kind, data) in binary_tree(bytes) {
        let path = TreePath::parse(path.as_bytes())
            .map_err(|e| PrepareError::Workspace(format!("{e:?}")))?;
        entries.push((path, kind, data));
    }
    let dir =
        RelativePath::parse(BINARY_DIR).map_err(|e| PrepareError::Workspace(format!("{e:?}")))?;
    let name =
        ContainerName::parse("prepare").map_err(|e| PrepareError::Workspace(format!("{e:?}")))?;
    let workspace = Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .map_err(|e| PrepareError::Workspace(e.to_string()))?;
    let encoded = workspace.encode();
    drop(workspace);
    let pod = SandboxSpec {
        phase: Phase::Prepare,
        containers: vec![ContainerSpec {
            name,
            rootfs: spec.rootfs.clone(),
        }],
        workspace: WorkspaceBytes::new(encoded),
        dependencies: Vec::new(),
        brokers: Vec::new(),
        limits: prepare_limits(size),
        user: spec.user,
    };
    let id = sandbox.create(&pod).map_err(PrepareError::Create)?;
    drop(pod);
    let sealed = sandbox.seal(&id, &[dir]);
    let destroyed = sandbox.destroy(&id);
    match (sealed, destroyed) {
        (Ok(layer), Ok(())) => Ok(BinaryLayer {
            layer,
            program: BINARY_PROGRAM.to_owned(),
        }),
        (Err(error), destroyed) => Err(PrepareError::Seal {
            error,
            destroy: destroyed.err(),
        }),
        (Ok(layer), Err(error)) => Err(PrepareError::Destroy {
            error,
            release: sandbox.release(&layer).err(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pin::tests::test_pin;
    use boneli_app::{Command, ExecResult, Limits, SandboxId, ServiceRefusals, WorkspaceExport};
    use std::sync::Mutex;

    /// A sandbox that records what it is asked and fails the steps it is
    /// told to; its workspace format is the real one (boneli-workspace),
    /// which `MemorySandbox` does not read.
    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        specs: Mutex<Vec<SandboxSpec>>,
        fail: Vec<&'static str>,
    }

    impl Recorder {
        fn failing(fail: Vec<&'static str>) -> Recorder {
            Recorder {
                fail,
                ..Recorder::default()
            }
        }

        fn step(&self, name: &'static str) -> Result<(), SandboxError> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(name.to_owned());
            if self.fail.contains(&name) {
                Err(SandboxError::Failed {
                    detail: format!("{name} failed"),
                    origin: boneli_app::FaultOrigin::Host,
                })
            } else {
                Ok(())
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl Sandbox for Recorder {
        fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
            spec.check().map_err(|p| SandboxError::Failed {
                detail: p.to_string(),
                origin: boneli_app::FaultOrigin::Host,
            })?;
            self.specs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(spec.clone());
            self.step("create")?;
            Ok(SandboxId::new("pod-1".to_owned()))
        }
        fn exec(&self, _: &SandboxId, _: &Command, _: &Limits) -> Result<ExecResult, SandboxError> {
            self.step("exec")
                .map(|()| unreachable!("prepare runs nothing"))
        }
        fn start(&self, _: &SandboxId, _: &Command) -> Result<(), SandboxError> {
            self.step("start")
        }
        fn service_refusals(&self, _: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
            Ok(Vec::new())
        }
        fn copy_out(&self, _: &SandboxId, _: &RelativePath) -> Result<Vec<u8>, SandboxError> {
            Err(SandboxError::NotFound)
        }
        fn export(&self, _: &SandboxId) -> Result<Vec<u8>, SandboxError> {
            Err(SandboxError::NotFound)
        }
        fn export_with_skipped(&self, _: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
            Err(SandboxError::Failed {
                detail: String::from("not in the test: only the gates read the listing"),
                origin: boneli_app::FaultOrigin::Host,
            })
        }
        fn seal(&self, _: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
            assert_eq!(paths.len(), 1);
            assert_eq!(paths[0].as_str(), BINARY_DIR);
            self.step("seal")?;
            Ok(LayerRef::new("layer-1".to_owned()))
        }
        fn release(&self, _: &LayerRef) -> Result<(), SandboxError> {
            self.step("release")
        }
        fn destroy(&self, _: &SandboxId) -> Result<(), SandboxError> {
            self.step("destroy")
        }
    }

    fn spec() -> BinarySpec {
        BinarySpec {
            rootfs: RootfsRef::new("rootfs-1".to_owned()),
            user: 1000,
        }
    }

    #[test]
    fn prepare_seals_the_checked_bytes() {
        let bytes = b"#!/bin/sh\nexit 0\n".to_vec();
        let pin = test_pin(&bytes);
        let sandbox = Recorder::default();
        let layer = prepare_binary(&sandbox, &spec(), bytes.clone(), &pin).expect("layer");
        assert_eq!(layer.layer.as_str(), "layer-1");
        assert_eq!(layer.program, "/workspace/.boneli-claude-code/claude");
        assert_eq!(sandbox.calls(), ["create", "seal", "destroy"]);
        let specs = sandbox
            .specs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pod = &specs[0];
        assert_eq!(pod.phase, Phase::Prepare);
        assert_eq!(pod.user, 1000);
        assert!(pod.brokers.is_empty() && pod.dependencies.is_empty());
        // The workspace is the binary tree, the executable byte for byte.
        let workspace = Workspace::<TreeRule>::decode(pod.workspace.as_bytes(), DEFAULT_MAX_NODES)
            .expect("decode");
        let entries: Vec<_> = workspace.iter().collect();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].0.as_bytes(), BINARY_PATH.as_bytes());
        assert_eq!(entries[0].1, Kind::Executable);
        assert_eq!(entries[0].2, &bytes[..]);
        for ((path, kind, data), (want_path, want_kind, want_data)) in
            entries.iter().zip(binary_tree(bytes.clone()))
        {
            assert_eq!(path.as_bytes(), want_path.as_bytes());
            assert_eq!(*kind, want_kind);
            assert_eq!(*data, &want_data[..]);
        }
        assert_eq!(pod.limits, prepare_limits(bytes.len() as u64));
    }

    #[test]
    fn binary_layer_tree_is_exact() {
        let tree = binary_tree(b"BIN".to_vec());
        let listed: Vec<(&str, Kind, &[u8])> = tree
            .iter()
            .map(|(p, k, d)| (*p, *k, d.as_slice()))
            .collect();
        let settings: &[u8] = br#"{"crossSessionInbound":"refuse","pluginConfigs":{"cc-plugin-agents-md@builtin":{"options":{"instructionFiles":"claude-md"}}}}"#;
        let indirection: &[u8] =
            b"# boneli workload environment\nunset CLAUDE_CODE_OAUTH_TOKEN\n. /tmp/boneli/workload.env || exit 125\n";
        assert_eq!(
            listed,
            [
                (".boneli-claude-code/claude", Kind::Executable, &b"BIN"[..]),
                (".boneli-claude-code/config/.claude.json", Kind::File, b"{}"),
                (
                    ".boneli-claude-code/config/settings.json",
                    Kind::File,
                    settings
                ),
                (".boneli-claude-code/home/.boneli", Kind::File, b""),
                (
                    ".boneli-claude-code/workload-env.sh",
                    Kind::File,
                    indirection
                ),
            ]
        );
        // In byte order, as `from_sorted` takes them, and every path under
        // the sealed directory.
        let mut sorted = listed.clone();
        sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        assert_eq!(sorted, listed);
        for (path, _, _) in &listed {
            assert!(path.starts_with(".boneli-claude-code/"), "{path}");
        }
        // The absolute paths claude is given are these, in the first
        // container's workspace (ADR-042, D4).
        use crate::invocation::{CONFIG_DIR, ENV_INDIRECTION_PATH, HOME_DIR};
        assert_eq!(BINARY_PROGRAM, format!("/workspace/{BINARY_PATH}"));
        assert_eq!(
            format!("{CONFIG_DIR}/settings.json"),
            format!("/workspace/{SETTINGS_PATH}")
        );
        assert_eq!(
            format!("{CONFIG_DIR}/.claude.json"),
            format!("/workspace/{CLAUDE_JSON_PATH}")
        );
        assert_eq!(
            format!("{HOME_DIR}/.boneli"),
            format!("/workspace/{HOME_ANCHOR_PATH}")
        );
        assert_eq!(
            ENV_INDIRECTION_PATH,
            format!("/workspace/{ENV_INDIRECTION_FILE}")
        );
    }

    #[test]
    fn prepare_limits_count_the_nodes() {
        // The nodes of the tree: the root, every directory a path implies
        // and every entry.
        let mut nodes = std::collections::BTreeSet::new();
        nodes.insert(String::new());
        for (path, _, _) in binary_tree(Vec::new()) {
            let parts: Vec<&str> = path.split('/').collect();
            for end in 1..=parts.len() {
                nodes.insert(parts[..end].join("/"));
            }
        }
        assert_eq!(nodes.len(), 9);
        assert_eq!(PREPARE_INODES, 2 * nodes.len() as u64);
        assert_eq!(prepare_limits(1).workspace_inodes, 18);
    }

    #[test]
    fn prepare_limits_are_the_smallest_a_pod_accepts() {
        let limits = prepare_limits(402_325_736);
        assert_eq!(limits.workspace_bytes, 402_325_736 + 1_048_576);
        assert_eq!(limits.check(1), Ok(()));
        // One less of any of them is refused.
        let mut less = limits;
        less.memory_bytes -= 1;
        assert!(less.check(1).is_err());
        let mut less = limits;
        less.processes -= 1;
        assert!(less.check(1).is_err());
        let mut less = limits;
        less.cpu_millis -= 1;
        assert!(less.check(1).is_err());
    }

    #[test]
    fn binary_off_the_pin_creates_no_pod() {
        let bytes = b"#!/bin/sh\nexit 0\n".to_vec();
        let pin = test_pin(&bytes);
        let sandbox = Recorder::default();
        let mut other = bytes.clone();
        other.push(b'\n');
        assert!(matches!(
            prepare_binary(&sandbox, &spec(), other, &pin),
            Err(PrepareError::Pin(PinProblem::Size { .. }))
        ));
        assert!(sandbox.calls().is_empty());
    }

    #[test]
    fn prepare_pod_is_destroyed_on_every_path() {
        let bytes = b"#!/bin/sh\nexit 0\n".to_vec();
        let pin = test_pin(&bytes);
        let failing = Recorder::failing(vec!["seal"]);
        let error = prepare_binary(&failing, &spec(), bytes.clone(), &pin).expect_err("seal");
        assert_eq!(failing.calls(), ["create", "seal", "destroy"]);
        assert!(matches!(error, PrepareError::Seal { destroy: None, .. }));
        let failing = Recorder::failing(vec!["seal", "destroy"]);
        let error = prepare_binary(&failing, &spec(), bytes.clone(), &pin).expect_err("both");
        assert!(matches!(
            error,
            PrepareError::Seal {
                destroy: Some(_),
                ..
            }
        ));
        assert!(error.to_string().contains("destroy failed"));
        // A pod that cannot be destroyed releases the layer it made.
        let failing = Recorder::failing(vec!["destroy"]);
        let error = prepare_binary(&failing, &spec(), bytes.clone(), &pin).expect_err("destroy");
        assert_eq!(failing.calls(), ["create", "seal", "destroy", "release"]);
        assert!(matches!(error, PrepareError::Destroy { release: None, .. }));
        let failing = Recorder::failing(vec!["create"]);
        assert!(matches!(
            prepare_binary(&failing, &spec(), bytes, &pin),
            Err(PrepareError::Create(_))
        ));
        assert_eq!(failing.calls(), ["create"]);
    }
}
