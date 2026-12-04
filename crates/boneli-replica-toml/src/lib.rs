//! Boneli adapter: replica configurations in TOML, behind the `Replica`
//! port (#13, ADR-058, `docs/adr/058-replica-configuration.md`;
//! `docs/ARCHITECTURE.md`, "Environment and data").
//!
//! This part holds what needs no pod:
//!
//! - [`config`]: the format, its types and the loader [`load`], which
//!   checks every rule of the format: bounded sizes and counts, required
//!   and unknown keys, unique names, image digests, the prepare egress
//!   allowlist in the egress proxy's own grammar (names on port 443 only,
//!   never GitHub's, and for a configuration an agent wrote only the
//!   operator's entries), pod limits through `PodLimits::check` plus the
//!   shim's task (ADR-050), seal paths, and each suite's minimum of
//!   passing cases and its exclusion arguments per architecture;
//! - [`template`]: placeholders in commands and variables, and the escaped
//!   name pattern of a single test;
//! - [`junit`]: a strict, bounded reader for the JUnit XML a suite writes
//!   inside the pod, which is hostile input on the host;
//! - [`verdict`]: which suite runs a single test, and the rule that says a
//!   run is green.
//!
//! The pod adapter that implements the port over the `ImageStore`,
//! `Sandbox` and `DataSnapshot` ports comes in part 3 of #13; [`check`] and
//! [`egress`] are the two operations it will take from here unchanged.
#![doc(test(attr(forbid(unsafe_code))))]

pub mod config;
pub mod junit;
pub mod template;
pub mod verdict;

pub use config::{Arch, Config, LoadPolicy, load};

use boneli_app::{ReplicaConfig, ReplicaError};

/// `Replica::check`: loads the configuration and drops the result.
pub fn check(config: &ReplicaConfig, policy: &LoadPolicy) -> Result<(), ReplicaError> {
    load(config, policy).map(|_| ())
}

/// `Replica::egress`: the configuration's prepare allowlist, canonical
/// `host:443`, for the composition root's egress proxy.
pub fn egress(config: &ReplicaConfig, policy: &LoadPolicy) -> Result<Vec<String>, ReplicaError> {
    load(config, policy).map(|c| c.prepare.egress)
}

#[cfg(test)]
mod tests;
