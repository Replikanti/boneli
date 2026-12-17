//! Boneli adapter: the `Sandbox` port on the Linux runtime of `boneli-sys`
//! (#8, ADR-007, ADR-042).
//!
//! A pod is one user and network namespace with a container per root
//! filesystem, in one cgroup that holds its limits. [`LinuxSandbox`]
//! creates pods, runs commands and services in them and ends them. All
//! writable storage is memory, sized by the spec, and the workspace crosses
//! the pod's boundary only in the workspace format of `boneli-workspace`
//! (ADR-010, D2): copied in while the first container's anchor waits at its
//! fill point, read back by `copy_out`, `export` and `seal` with the pod
//! frozen. After every operation the pod is checked, and one that the OOM
//! killer, a lost keeper or supervisor, a dead service or a dead anchor hit
//! has failed for good (ADR-042, D8).
//!
//! The [`tree`] module reads what a pod wrote:
//!
//! - [`tree::read_file`] is `copy_out`: one regular file of the workspace,
//!   never through a symlink or a mount point.
//! - [`tree::export`] walks the workspace into the workspace format, under
//!   the tree path rule [`tree::TreeRule`] (ADR-018), with a node, a name
//!   and a byte cap.
//! - [`tree::copy_tree`] is `seal`'s copier: it streams the listed
//!   directories into a new layer directory under the same rules and caps.
//!
//! All three resolve only through `boneli_sys::fs::open_beneath`, so
//! nothing an agent planted in the tree points the runner, which holds the
//! git token, at a path outside it (ADR-042, D5).
#![doc(test(attr(forbid(unsafe_code))))]

mod config;
mod faults;
mod layers;
mod names;
mod outcome;
mod pod;
mod preflight;
mod sandbox;
pub mod tree;

#[cfg(test)]
mod host;

pub use config::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandboxConfig, MAX_IMAGE_LAYERS, OpenError, Overridden, ProgramError, Rootfs, RootfsError,
    check_program,
};
pub use layers::LayerDisk;
pub use pod::SHIM_PATH;
pub use preflight::HostGap;
pub use sandbox::LinuxSandbox;
