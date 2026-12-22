//! Boneli adapter: replica configurations in TOML, behind the `Replica`
//! port (#13, ADR-058, `docs/adr/058-replica-configuration.md`;
//! `docs/ARCHITECTURE.md`, "Environment and data").
//!
//! - [`config`]: the format, its types and the loader [`load`], which
//!   checks every rule of the format: bounded sizes and counts, required
//!   and unknown keys, unique names, image digests, the prepare egress
//!   allowlist in the egress proxy's own grammar (names on port 443 only,
//!   never GitHub's, and for a configuration an agent wrote only the
//!   operator's entries), pod limits through `PodLimits::check` plus the
//!   shim's task (ADR-050), seal paths, and each suite's minimum of
//!   passing cases and its exclusion arguments per architecture; and for
//!   a configuration an agent wrote the operator's rules on top
//!   ([`LoadPolicy`], ADR-072 D2): only catalogue images, byte for byte,
//!   no exclusion and no limit above the operator's maxima;
//! - [`template`]: placeholders in commands and variables, and the escaped
//!   name pattern of a single test;
//! - [`junit`]: a strict, bounded reader for the JUnit XML a suite writes
//!   inside the pod, which is hostile input on the host;
//! - [`verdict`]: which suite runs a single test, and the rule that says a
//!   run is green;
//! - [`pod`]: [`ReplicaPods`], the port itself over the `ImageStore`,
//!   `Sandbox` and `DataSnapshot` ports (part 3 of #13, ADR-058 D9), and
//!   [`readback`], the strict readers of what it reads back from a pod
//!   besides the report, and [`server_lock`], the SQL that locks the
//!   database superuser out of a gate pod (#324, ADR-092), and
//!   [`server_start`], the start and health of the PostgreSQL server a
//!   configuration declares, which the runner runs itself (#330,
//!   ADR-097);
//! - [`artifact`]: the fetch of an operator artifact on the runner, an
//!   `https` file pinned by its length and SHA-256, through the
//!   composition root's `Dial` (#243, ADR-070, D3); the pod adapter
//!   places it into the Prepare pod before the first step (D4);
//! - [`render`]: the canonical writer of the format and the adoption
//!   that rewrites every suite's minimum and the prepare egress through it
//!   (#14, ADR-072 D5).
#![doc(test(attr(forbid(unsafe_code))))]

pub mod artifact;
pub mod config;
pub mod junit;
mod placement;
pub mod pod;
pub mod readback;
pub mod render;
pub mod server_lock;
pub mod server_start;
pub mod template;
pub mod verdict;

pub use config::{Arch, Config, LoadPolicy, Repository, RepositoryProblem, load};
pub use pod::{
    AgentExtra, ArtifactFetch, DataAdapter, DataFactory, DataPlan, EGRESS_BROKER, Parts,
    PartsProblem, ReplicaPods, overlay_environment,
};

use boneli_app::{ReplicaConfig, ReplicaError};

/// `Replica::check` of the format alone: loads the configuration and drops
/// the result. [`ReplicaPods`] adds its own rule on top (the data prefix).
pub fn check(config: &ReplicaConfig, policy: &LoadPolicy) -> Result<(), ReplicaError> {
    load(config, policy).map(|_| ())
}

/// `Replica::egress` of the format alone: the configuration's prepare
/// allowlist, canonical `host:443`, for the composition root's egress
/// proxy.
pub fn egress(config: &ReplicaConfig, policy: &LoadPolicy) -> Result<Vec<String>, ReplicaError> {
    load(config, policy).map(|c| c.prepare.egress)
}

#[cfg(test)]
mod checks_tests;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod fake_http;
#[cfg(test)]
mod pod_tests;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod tests;
